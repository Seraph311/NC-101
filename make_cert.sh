#!/usr/bin/env bash
set -euo pipefail
umask 077

LAN_IP="${1:-$(hostname -I | awk '{print $1}')}"
if [[ -z "$LAN_IP" ]]; then
  echo "Could not detect a LAN IP. Pass one as: ./make_cert.sh 192.168.1.10" >&2
  exit 1
fi

openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout key.pem \
  -out cert.pem \
  -subj "/CN=shopshare.local" \
  -addext "subjectAltName=DNS:shopshare.local,IP:${LAN_IP}"

chmod 600 key.pem
echo "Created cert.pem and key.pem for shopshare.local and ${LAN_IP}."
