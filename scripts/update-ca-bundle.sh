#!/bin/sh
# Refresh certs/cacert.pem from p11-kit's Mozilla NSS trust store or curl.se (--fetch).
set -eu
cd "$(dirname "$0")/.."
mkdir -p certs
tmp=$(mktemp certs/cacert.pem.XXXXXX)
trap 'rm -f "$tmp"' EXIT

if [ "${1:-}" = "--fetch" ]; then
    curl --fail --show-error --silent --proto '=https' --tlsv1.2 --max-time 30 \
        https://curl.se/ca/cacert.pem -o "$tmp"
elif command -v trust >/dev/null 2>&1; then
    trust extract --format=pem-bundle --filter=ca-anchors --purpose=server-auth "$tmp"
elif [ -r /etc/ssl/certs/ca-certificates.crt ]; then
    cp /etc/ssl/certs/ca-certificates.crt "$tmp"
else
    echo "No trust store extractor found; run with --fetch or install p11-kit." >&2
    exit 1
fi

count=$(grep -c 'BEGIN CERTIFICATE' "$tmp" || true)
if [ "$count" -lt 50 ]; then
    echo "Refusing suspiciously small CA bundle ($count certs)" >&2
    exit 1
fi
chmod 0644 "$tmp"
mv "$tmp" certs/cacert.pem
echo "Updated certs/cacert.pem ($count certificates)"
