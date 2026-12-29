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
# removes the container and its volume at exit.
#
#   hack/pg.sh go test ./internal/store/
#   hack/pg.sh hack/e2e-pg.sh
set -euo pipefail

image=postgres:18@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579

[[ $# -gt 0 ]] || { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

dir=$(mktemp -d)
name=""
server_bin=""
cleanup() {
	if [[ -n $name ]]; then
		docker rm -f -v "$name" >/dev/null 2>&1 || true
	elif [[ -n $server_bin && -f $dir/data/postmaster.pid ]]; then
		"$server_bin/pg_ctl" -D "$dir/data" -m immediate stop >/dev/null 2>&1 || true
	fi
	rm -rf "$dir"
}
trap cleanup EXIT

if [[ ${PG_DOCKER:-} != 1 ]]; then
	if [[ -n ${PG_BIN:-} ]]; then
		server_bin=$PG_BIN
	elif command -v initdb >/dev/null && command -v pg_ctl >/dev/null; then
		server_bin=$(dirname "$(command -v initdb)")
	elif [[ -d /usr/lib/postgresql ]]; then
		server_bin=$(find /usr/lib/postgresql -maxdepth 2 -name bin -type d | sort -V | tail -1)
	fi
fi

export PGPASSWORD
PGPASSWORD=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
if [[ -n $server_bin && -x $server_bin/initdb ]]; then
	printf '%s\n' "$PGPASSWORD" >"$dir/pwfile"
	"$server_bin/initdb" -D "$dir/data" -U postgres -A scram-sha-256 --pwfile="$dir/pwfile" -E UTF8 >"$dir/initdb.log"
	for _ in 1 2 3 4 5; do
		port=$((20000 + RANDOM % 40000))
		if "$server_bin/pg_ctl" -D "$dir/data" -l "$dir/server.log" -w -t 30 \
			-o "-c listen_addresses=127.0.0.1 -p $port -k $dir" start >/dev/null; then
			break
		fi
		port=""
	done
	[[ -n $port ]] || { cat "$dir/server.log" >&2; exit 1; }
	cat >"$dir/psql" <<EOF
#!/usr/bin/env bash
exec "$server_bin/psql" -X -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -p $port -U postgres -d postgres "\$@"
EOF
	echo "pg: Postgres $("$server_bin/postgres" --version | awk '{ print $3 }') from $server_bin on 127.0.0.1:$port" >&2
else
	command -v docker >/dev/null || { echo "pg: no initdb (set PG_BIN) and no docker" >&2; exit 1; }
	name=krg-pg-$$
	printf 'POSTGRES_PASSWORD=%s\n' "$PGPASSWORD" >"$dir/env"
	docker run -d --name "$name" --env-file "$dir/env" -p 127.0.0.1::5432 "$image" >/dev/null
	for _ in $(seq 1 120); do
		# The image's first start runs a server on the socket only, then
		# restarts it: ready on TCP is ready for good.
		docker exec "$name" pg_isready -q -h 127.0.0.1 -U postgres && break
		sleep 0.5
	done
	docker exec "$name" pg_isready -q -h 127.0.0.1 -U postgres || { docker logs "$name" >&2; exit 1; }
	port=$(docker port "$name" 5432/tcp | head -1)
	port=${port##*:}
	cat >"$dir/psql" <<EOF
#!/usr/bin/env bash
exec docker exec -i $name psql -X -q -v ON_ERROR_STOP=1 -U postgres -d postgres "\$@"
EOF
	echo "pg: Postgres $(docker exec "$name" postgres --version | awk '{ print $3 }') in container $name on 127.0.0.1:$port" >&2
fi
chmod +x "$dir/psql"

export KRG_TEST_POSTGRES="postgres://postgres@127.0.0.1:$port/postgres?sslmode=disable"
export KRG_PSQL=$dir/psql
"$@"
