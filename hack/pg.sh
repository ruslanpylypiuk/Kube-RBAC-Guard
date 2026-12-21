#!/usr/bin/env bash
# Usage: pg.sh <command> [args...]
# Starts a Postgres on 127.0.0.1 in a scratch directory, runs the command,
# then stops the server and deletes the directory. The command gets
# KRG_TEST_POSTGRES, the superuser's URL without its password, PGPASSWORD,
# and KRG_PSQL, a psql that runs as the superuser.
#
# It runs initdb and pg_ctl from PG_BIN, from PATH, or from the newest
# /usr/lib/postgresql/*/bin. Without them, or with PG_DOCKER=1, it runs the
# pinned postgres:18 image instead, on a random port of 127.0.0.1, and
# removes the container at exit.
#
#   hack/pg.sh go test ./internal/store/
#   hack/pg.sh hack/e2e-pg.sh
set -euo pipefail

IMAGE=postgres:18@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579

[[ $# -gt 0 ]] || { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

DIR=$(mktemp -d)
NAME=""
BIN=""
cleanup() {
	if [[ -n $NAME ]]; then
		docker rm -f "$NAME" >/dev/null 2>&1 || true
	elif [[ -n $BIN && -f $DIR/data/postmaster.pid ]]; then
		"$BIN/pg_ctl" -D "$DIR/data" -m immediate stop >/dev/null 2>&1 || true
	fi
	rm -rf "$DIR"
}
trap cleanup EXIT

if [[ ${PG_DOCKER:-} != 1 ]]; then
	if [[ -n ${PG_BIN:-} ]]; then
		BIN=$PG_BIN
	elif command -v initdb >/dev/null && command -v pg_ctl >/dev/null; then
		BIN=$(dirname "$(command -v initdb)")
	elif [[ -d /usr/lib/postgresql ]]; then
		BIN=$(find /usr/lib/postgresql -maxdepth 2 -name bin -type d | sort -V | tail -1)
	fi
fi

export PGPASSWORD
PGPASSWORD=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
if [[ -n $BIN && -x $BIN/initdb ]]; then
	printf '%s\n' "$PGPASSWORD" >"$DIR/pwfile"
	"$BIN/initdb" -D "$DIR/data" -U postgres -A scram-sha-256 --pwfile="$DIR/pwfile" -E UTF8 >"$DIR/initdb.log"
	for _ in 1 2 3 4 5; do
		PORT=$((20000 + RANDOM % 40000))
		if "$BIN/pg_ctl" -D "$DIR/data" -l "$DIR/server.log" -w -t 30 \
			-o "-c listen_addresses=127.0.0.1 -p $PORT -k $DIR" start >/dev/null; then
			break
		fi
		PORT=""
	done
	[[ -n $PORT ]] || { cat "$DIR/server.log" >&2; exit 1; }
	cat >"$DIR/psql" <<EOF
#!/usr/bin/env bash
exec "$BIN/psql" -X -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -p $PORT -U postgres -d postgres "\$@"
EOF
	echo "pg: Postgres $("$BIN/postgres" --version | awk '{ print $3 }') from $BIN on 127.0.0.1:$PORT" >&2
else
	command -v docker >/dev/null || { echo "pg: no initdb (set PG_BIN) and no docker" >&2; exit 1; }
	NAME=krg-pg-$$
	printf 'POSTGRES_PASSWORD=%s\n' "$PGPASSWORD" >"$DIR/env"
	docker run -d --name "$NAME" --env-file "$DIR/env" -p 127.0.0.1::5432 "$IMAGE" >/dev/null
	for _ in $(seq 1 120); do
		# The image's first start runs a server on the socket only, then
		# restarts it: ready on TCP is ready for good.
		docker exec "$NAME" pg_isready -q -h 127.0.0.1 -U postgres && break
		sleep 0.5
	done
	docker exec "$NAME" pg_isready -q -h 127.0.0.1 -U postgres || { docker logs "$NAME" >&2; exit 1; }
	PORT=$(docker port "$NAME" 5432/tcp | head -1)
	PORT=${PORT##*:}
	cat >"$DIR/psql" <<EOF
#!/usr/bin/env bash
exec docker exec -i $NAME psql -X -q -v ON_ERROR_STOP=1 -U postgres -d postgres "\$@"
EOF
	echo "pg: Postgres $(docker exec "$NAME" postgres --version | awk '{ print $3 }') in container $NAME on 127.0.0.1:$PORT" >&2
fi
chmod +x "$DIR/psql"

export KRG_TEST_POSTGRES="postgres://postgres@127.0.0.1:$PORT/postgres?sslmode=disable"
export KRG_PSQL=$DIR/psql
"$@"
