#!/bin/sh
# Start the patched TLS server (the control). Same setup as vulnerable/.
set -eu

OPENSSL=/opt/openssl-1.0.1g/bin/openssl
PORT=4433
CERT=/tmp/cert.pem
KEY=/tmp/key.pem

# If a command is given (e.g. `openssl version`), run it and stop.
if [ "$#" -gt 0 ]; then
  exec "$@"
fi

# Load this player's secrets (generated once by the `secrets-init` service).
if [ -f /labcfg/secrets.env ]; then
  # shellcheck disable=SC1091
  . /labcfg/secrets.env
fi

# Same leakable material as vulnerable/: the login credentials, the session token,
# and the TLS private key all sit in this server's heap — 1.0.1g just won't hand
# them out. The level-1 flag is intentionally NOT planted here (as in vulnerable/):
# only the leakable material lives in memory.
: "${LAB_USER:?LAB_USER not set}"
: "${LAB_PASS:?LAB_PASS not set}"
: "${LAB_TOKEN:?LAB_TOKEN not set}"

# Self-signed cert + RSA private key. The key is kept resident in heap below
# (planted as keypem=...) exactly as in vulnerable/, so defense-01 compares like
# with like: identical secrets present, only the OpenSSL version differs.
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$KEY" -out "$CERT" -subj "/CN=patched.lab" >/dev/null 2>&1

# Encode the PEM onto one line (newlines -> '~', spaces -> '_') and prepend the
# same 256-byte pad as vulnerable/, so the planted request is the same shape.
KEYLINE=$(tr '\n ' '~_' < "$KEY")
PAD=$(printf 'P%.0s' $(seq 1 256))

# TLS server on port 4433.
"$OPENSSL" s_server -accept "$PORT" -cert "$CERT" -key "$KEY" -WWW &
SERVER_PID=$!

cleanup() { kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup INT TERM

sleep 1

# Plant the SAME request as vulnerable/ — pad, credentials, session token, and the
# private key — so defense-01's control is honest: identical secrets sit in heap,
# and only the patched OpenSSL version stops the over-read. Keep this request in
# sync with vulnerable/entrypoint.sh.
i=0
while kill -0 "$SERVER_PID" 2>/dev/null; do
  printf 'GET /?pad=%s&user=%s&pass=%s&session=%s&keypem=%s HTTP/1.0\r\n\r\n' \
    "$PAD" "$LAB_USER" "$LAB_PASS" "$LAB_TOKEN" "$KEYLINE" \
    | "$OPENSSL" s_client -quiet -connect localhost:"$PORT" >/dev/null 2>&1 || true
  i=$((i + 1))
  [ "$i" -ge 3 ] && { i=0; sleep 1; }
done

wait "$SERVER_PID"
