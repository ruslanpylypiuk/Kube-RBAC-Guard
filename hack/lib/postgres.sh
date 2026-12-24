# shellcheck shell=bash
# Shared by the scripts whose clusters collect into one Postgres container
# with TLS, set up by the SQL of docs/deploy.md. The caller sources
# hack/lib/demo.sh and hack/lib/incluster.sh, and sets WORK, ROOT, PG (the
# container's name), PG_IMAGE, PG_HOST (the name every cluster knows Postgres
# by, which its certificate holds) and fail.

sql() { # database; reads SQL from stdin
	docker exec -i "$PG" psql -X -q -A -t -v ON_ERROR_STOP=1 -U postgres -d "$1"
}

# guide_sql prints the SQL under a heading of docs/deploy.md, up to the next
# heading, with this run's password in place of '...'.
guide_sql() { # heading
	awk -v h="$1" '$0 == h {on = 1; next} on && /^#/ {exit} on && /^ *```sql$/ {code = 1; next} /^ *```$/ {code = 0} on && code' \
		"$ROOT/docs/deploy.md" | sed "s/'\.\.\.'/'$PASSWORD'/" | grep . || fail "docs/deploy.md has no SQL under $1"
}

postgres_up() {
	local i
	step "starting Postgres with TLS, and the database of docs/deploy.md"
	postgres_certs "$WORK/pg" "$PG_HOST"
	PASSWORD=$(openssl rand -hex 16)
	printf '%s' "$PASSWORD" >"$WORK/pg/password"
	printf 'POSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 16)" >"$WORK/pg/env"
	# Postgres reads its key only from a file of its own user.
	# shellcheck disable=SC2016 # the container's shell expands $@
	docker run -d --name "$PG" --env-file "$WORK/pg/env" -v "$WORK/pg:/certs:ro" --entrypoint bash "$PG_IMAGE" -c \
		'install -o postgres -m 600 /certs/tls.key /certs/tls.crt /var/lib/postgresql/ && exec docker-entrypoint.sh "$@"' _ \
		postgres -c ssl=on -c ssl_cert_file=/var/lib/postgresql/tls.crt -c ssl_key_file=/var/lib/postgresql/tls.key >/dev/null
	for i in $(seq 1 120); do
		docker exec "$PG" pg_isready -q -h 127.0.0.1 -U postgres && break
		[[ $i -lt 120 ]] || fail "Postgres did not start: $(docker logs "$PG" 2>&1 | tail -5)"
		sleep 0.5
	done
	guide_sql "## Postgres" | sql postgres
}

# postgres_reach lets the pods of the cluster reach the container by PG_HOST.
postgres_reach() { # the cluster's docker network
	docker network connect "$1" "$PG"
	k create namespace database >/dev/null
	k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Service
metadata: {name: postgres, namespace: database}
spec: {ports: [{port: 5432}]}
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: postgres-1, namespace: database, labels: {kubernetes.io/service-name: postgres}}
addressType: IPv4
ports: [{port: 5432}]
endpoints: [{addresses: [$(docker inspect -f "{{(index .NetworkSettings.Networks \"$1\").IPAddress}}" "$PG")]}]
YAML
}

# secrets writes the Secrets the chart mounts for the database.
secrets() { # namespace
	k create namespace "$1" >/dev/null
	k -n "$1" create secret generic kbg-db --from-file=password="$WORK/pg/password" >/dev/null
	k -n "$1" create secret generic kbg-db-ca --from-file=ca.crt="$WORK/pg/ca.crt" >/dev/null
}
