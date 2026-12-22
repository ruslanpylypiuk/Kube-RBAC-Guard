# shellcheck shell=bash
# Shared by the scripts that install the chart in a local cluster. The caller
# sources hack/lib/demo.sh and sets NODE (the container of the cluster's one
# node), NS (the namespace of the release looked at) and, for settle_retries,
# DEMO_AT (when demo_setup ended, in seconds).

# settle_retries waits until RETRY_HORIZON seconds after demo_setup. The API
# server retries a batch it failed to send, to a webhook nobody served yet,
# five times over about 90 seconds. A collector that started sooner would
# receive events from before demo/excess's RoleBinding existed, its window
# would start before the binding, and the binding's unused grants would read
# Unobservable, not Unused.
RETRY_HORIZON=${RETRY_HORIZON:-110}
settle_retries() {
	local wait=$((DEMO_AT + RETRY_HORIZON - $(date +%s)))
	if [[ $wait -gt 0 ]]; then
		step "waiting ${wait}s for the API server's retries of batches older than demo/excess to end"
		sleep "$wait"
	fi
}

# cgroup_file prints a file of a container's cgroup, read on the node.
cgroup_file() { # pod, container, file
	local id
	id=$(k -n "$NS" get pod "$1" -o jsonpath="{.status.containerStatuses[?(@.name==\"$2\")].containerID}")
	id=${id#*://}
	# shellcheck disable=SC2016 # the node's shell expands $1 and $2
	docker exec "$NODE" sh -c 'cat "$(find /sys/fs/cgroup -type d -name "*$1*" | head -1)/$2"' _ "$id" "$3" 2>/dev/null
}

# cgroup_mib prints a container's memory.current or memory.peak in MiB.
cgroup_mib() { # pod, container, file
	local bytes
	bytes=$(cgroup_file "$@") && [[ -n $bytes ]] && echo $((bytes / 1048576))
}

# container_memory prints a container's memory now, split into its own (anon)
# and the files the kernel charged to it, which it can drop, and its peak.
container_memory() { # pod, container
	local now peak split
	if now=$(cgroup_mib "$1" "$2" memory.current) && peak=$(cgroup_mib "$1" "$2" memory.peak); then
		split=$(cgroup_file "$1" "$2" memory.stat | awk '$1 == "anon" || $1 == "file" {printf "%s%s %d", sep, $1, $2 / 1048576; sep = ", "}')
		echo "$now MiB now ($split), $peak MiB peak"
	else
		echo unavailable
	fi
}

# verdict prints PASS or FAIL for a check by the status of its command.
verdict() { # description, value, command...
	local d=$1 v=$2
	shift 2
	if "$@"; then
		printf '  PASS  %-36s %s\n' "$d" "$v"
	else
		printf '  FAIL  %-36s %s\n' "$d" "$v"
		return 1
	fi
}

# postgres_certs writes a CA and a server certificate for a host name to DIR:
# ca.crt, tls.crt and tls.key.
postgres_certs() { # dir, host
	local dir=$1 host=$2
	mkdir -p "$dir"
	openssl ecparam -name prime256v1 -genkey -noout -out "$dir/ca.key"
	openssl req -x509 -new -key "$dir/ca.key" -subj "/CN=kuberbacguard-e2e-postgres-ca" -days 1 -out "$dir/ca.crt"
	openssl ecparam -name prime256v1 -genkey -noout -out "$dir/tls.key"
	openssl req -new -key "$dir/tls.key" -subj "/CN=$host" -out "$dir/tls.csr"
	printf 'subjectAltName=DNS:%s,DNS:%s.cluster.local\nextendedKeyUsage=serverAuth\n' "$host" "$host" >"$dir/tls.ext"
	openssl x509 -req -in "$dir/tls.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
		-days 1 -extfile "$dir/tls.ext" -out "$dir/tls.crt" 2>/dev/null
}
