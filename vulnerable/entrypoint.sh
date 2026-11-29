#!/bin/sh
# Start the vulnerable TLS server and keep the fake secrets in its memory.
set -eu

OPENSSL=/opt/openssl-1.0.1f/bin/openssl
PORT=4433
CERT=/tmp/cert.pem
KEY=/tmp/key.pem
PUB=/tmp/pub.pem
# Shared with the webapp so the portal can publish the encrypted level-2 flag.
SHARE=/share
ENC="$SHARE/flag2.enc"

# If a command is given (e.g. `openssl version`), just run it and stop.
if [ "$#" -gt 0 ]; then
  exec "$@"
fi

# Load this player's secrets, generated once into the shared lab config by the
# `secrets-init` service (see docker-compose.yml). This keeps the lab a
# one-command start: `docker compose up` needs no manual secrets step.
if [ -f /labcfg/secrets.env ]; then
  # shellcheck disable=SC1091
  . /labcfg/secrets.env
fi

# Secrets come from shared/secrets.env; fail early if missing.
: "${LAB_USER:?LAB_USER not set}"
: "${LAB_PASS:?LAB_PASS not set}"
: "${LAB_TOKEN:?LAB_TOKEN not set}"
: "${LAB_FLAG_L2:?LAB_FLAG_L2 not set}"
: "${LAB_FLAG_L4:?LAB_FLAG_L4 not set}"
# LAB_FLAG (level 1) is intentionally not used here: the level-1 flag must not
# live in this server's memory — only the leakable material does (login
# credentials, the session token, and the TLS private key).

# Self-signed cert + RSA private key. This KEY is the level-2 objective: it is
# kept resident in the server's heap (below) so a Heartbleed over-read leaks it.
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$KEY" -out "$CERT" -subj "/CN=vulnerable.lab" >/dev/null 2>&1

# Encrypt the level-2 flag to THIS boot's public key and publish the ciphertext.
# The ciphertext is public (served by the portal at /flag2.enc); only the leaked
# private key can decrypt it. Recovering the key == decrypting the flag.
mkdir -p "$SHARE"
"$OPENSSL" x509 -in "$CERT" -pubkey -noout > "$PUB" 2>/dev/null
if printf '%s' "$LAB_FLAG_L2" \
  | "$OPENSSL" pkeyutl -encrypt -pubin -inkey "$PUB" -out "$ENC" 2>/dev/null; then
  echo "[*] Level-2 flag encrypted to this server's public key -> $ENC (served at /flag2.enc)"
else
  # Don't let a failed encrypt abort boot (set -e): levels 1 and 3 must still
  # work, and the portal serves 404 for /flag2.enc until the ciphertext exists.
  # RSA-2048 PKCS#1 can only wrap ~245 bytes, so an over-long LAB_FLAG_L2 lands here.
  echo "[!] WARNING: could not encrypt LAB_FLAG_L2 (keep it under ~245 bytes); level 2 ciphertext not published." >&2
fi

# Level 4: record a victim TLS session that carries the flag, so a player who
# leaks the private key (level 2) can decrypt the capture and recover it. A
# throwaway TLS server on a private port uses the SAME key, forced onto an
# RSA-key-exchange cipher (AES128-SHA, no forward secrecy) so the key alone
# decrypts the session. It is killed right after, so LAB_FLAG_L4 never enters the
# heap-resident :4433 server and cannot be leaked directly — only decrypted.
CAP_PORT=4434
PCAP="$SHARE/flag4.pcap"
tcpdump -U -i lo -s 0 -w "$PCAP" "tcp port $CAP_PORT" >/dev/null 2>&1 &
CAP_TCPDUMP=$!
sleep 1
# -WWW: answer the request over TLS (plain echo-mode s_server resets the
# handshake when its stdin isn't a tty). The GET's query carries the flag.
"$OPENSSL" s_server -accept "$CAP_PORT" -cert "$CERT" -key "$KEY" \
  -cipher AES128-SHA -WWW >/dev/null 2>&1 &
CAP_SERVER=$!
sleep 1
# The victim sends the flag inside an RSA-encrypted request; the throwaway server
# need not even understand it — the bytes are on the wire and in the capture.
printf 'GET /account?corp_secret=%s HTTP/1.0\r\n\r\n' "$LAB_FLAG_L4" \
  | "$OPENSSL" s_client -connect localhost:"$CAP_PORT" -cipher AES128-SHA -quiet \
      >/dev/null 2>&1 &
CAP_CLIENT=$!
sleep 2
kill "$CAP_CLIENT" "$CAP_SERVER" 2>/dev/null || true
kill -INT "$CAP_TCPDUMP" 2>/dev/null || true
wait "$CAP_TCPDUMP" 2>/dev/null || true
echo "[*] Level-4 victim session captured -> $PCAP (served at /flag4.pcap)"

# Put the PEM on a single line so the replay loop can plant it with the same
# proven GET primitive as the credentials (a multi-line body needs a POST, which
# wedges the single-threaded s_server). Newlines -> '~', spaces -> '_', so the
# request line stays valid (no spaces) and the key is still greppable in memory
# as -----BEGIN_PRIVATE_KEY-----~...  The player reverses it with `tr '~_' '\n '`.
KEYLINE=$(tr '\n ' '~_' < "$KEY")
# The Heartbleed over-read starts a fixed offset into the request buffer, so the
# first bytes of whatever we plant are always lost. Prepend throwaway padding so
# that lost head falls in the padding and the whole key is captured intact.
PAD=$(printf 'P%.0s' $(seq 1 256))

# TLS server on port 4433.
"$OPENSSL" s_server -accept "$PORT" -cert "$CERT" -key "$KEY" -WWW &
SERVER_PID=$!

cleanup() { kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup INT TERM

sleep 1

# Plant ALL the secrets in ONE padded request so a single over-read leaks them
# together: the login credentials (level 1), the TLS private key (level 2), and
# the victim's live session token (level 3, the session= field). A separate small
# request gets overwritten in the heap by the big key request, so it would rarely
# leak; keeping them in one request fixes that.
# The GET primitive is answered by -WWW and then closed, so s_client exits
# cleanly and the single-threaded server is never wedged. The leading pad absorbs
# the fixed head-loss of the over-read; the credentials sit right after it, the
# key after those.
i=0
while kill -0 "$SERVER_PID" 2>/dev/null; do
  printf 'GET /?pad=%s&user=%s&pass=%s&session=%s&keypem=%s HTTP/1.0\r\n\r\n' \
    "$PAD" "$LAB_USER" "$LAB_PASS" "$LAB_TOKEN" "$KEYLINE" \
    | "$OPENSSL" s_client -quiet -connect localhost:"$PORT" >/dev/null 2>&1 || true
  i=$((i + 1))
  [ "$i" -ge 3 ] && { i=0; sleep 1; }
done

wait "$SERVER_PID"
