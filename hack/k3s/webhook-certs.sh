#!/usr/bin/env bash
# Writes, unless present, a CA and a serving certificate for the collector's
# webhook on 127.0.0.1 (DIR/ca.crt, DIR/tls.crt, DIR/tls.key), and the API
# server's webhook kubeconfig (DIR/apiserver/kubeconfig) that trusts the CA
# and points at the NodePort on loopback.
set -euo pipefail

DIR=${1:?usage: webhook-certs.sh DIR [NODEPORT]}
PORT=${2:-30443}
mkdir -p "$DIR/apiserver"
if [[ ! -s $DIR/tls.crt || ! -s $DIR/tls.key || ! -s $DIR/ca.crt ]]; then
	openssl ecparam -name prime256v1 -genkey -noout -out "$DIR/ca.key"
	openssl req -x509 -new -key "$DIR/ca.key" -subj "/CN=kuberbacguard-local-ca" -days 365 -out "$DIR/ca.crt"
	openssl ecparam -name prime256v1 -genkey -noout -out "$DIR/tls.key"
	openssl req -new -key "$DIR/tls.key" -subj "/CN=kuberbacguard-webhook" -out "$DIR/tls.csr"
	printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n' >"$DIR/tls.ext"
	openssl x509 -req -in "$DIR/tls.csr" -CA "$DIR/ca.crt" -CAkey "$DIR/ca.key" -CAcreateserial \
		-days 365 -extfile "$DIR/tls.ext" -out "$DIR/tls.crt" 2>/dev/null
	chmod 600 "$DIR/ca.key" "$DIR/tls.key"
fi
cat >"$DIR/apiserver/kubeconfig" <<KUBECONFIG
apiVersion: v1
kind: Config
clusters:
  - name: kuberbacguard
    cluster:
      server: https://127.0.0.1:$PORT/
      certificate-authority-data: $(base64 <"$DIR/ca.crt" | tr -d '\n')
contexts:
  - name: kuberbacguard
    context: {cluster: kuberbacguard, user: kube-apiserver}
current-context: kuberbacguard
users:
  - name: kube-apiserver
    user: {}
KUBECONFIG
