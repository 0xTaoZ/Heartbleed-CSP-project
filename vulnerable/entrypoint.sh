#!/bin/sh
# Start the vulnerable TLS server and keep the fake secrets in its memory.
set -eu

OPENSSL=/opt/openssl-1.0.1f/bin/openssl
PORT=4433
CERT=/tmp/cert.pem
KEY=/tmp/key.pem
DER=/tmp/key.der
# Shared with the webapp so the portal can publish the level-3 ciphertext and
# the level-4 packet capture.
SHARE=/share
ENC="$SHARE/flag3.enc"
PCAP="$SHARE/flag4.pcap"
# Persistent copies of the level-4 key pair in the shared volume. The vulnerable
# server can be restarted or recreated mid-session (restart: unless-stopped, and
# a later `docker compose run attacker` re-evaluates the dependency graph), and a
# container recreate gives a fresh /tmp. Regenerating the key there would desync
# it from the already-published flag4.pcap, so the leaked key would no longer
# decrypt the capture. Persisting the key pair here — and the capture, which
# already lives in the volume — keeps the heap key and the capture in lockstep
# for the life of the lab. A fresh `docker compose up` (which wipes the volume
# via `down -v`) still starts from a brand-new key. The webapp mounts this volume
# read-only and serves a strict path allowlist (/flag3.enc, /flag4.pcap only), so
# these key files are never downloadable — level 4 still requires the leak.
KEYSTORE="$SHARE/tlskey.pem"
CERTSTORE="$SHARE/tlscert.pem"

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
: "${LAB_VAULT:?LAB_VAULT not set}"
: "${LAB_FLAG_L3:?LAB_FLAG_L3 not set}"
: "${LAB_FLAG_L4:?LAB_FLAG_L4 not set}"
# LAB_FLAG (level 1) and LAB_FLAG_L2 (level 2, the victim's dashboard flag) are
# intentionally NOT used here: they must never live in this server's memory.
# Only the leakable *material* does — the login credentials (level 1), the live
# session token (level 2), the vault passphrase (level 3), and the TLS private
# key (level 4). The flags behind them are revealed by the portal or recovered
# by decryption, so leaking them directly is impossible.

# Self-signed cert + RSA private key. This KEY is the level-4 objective: it is
# kept resident in the server's heap (below, planted as raw binary DER) so a
# Heartbleed over-read leaks it, and it is the SAME key the level-4 capture used.
# Reuse the persisted key pair and capture if a previous boot already produced
# them (see KEYSTORE/CERTSTORE above), so a restart or recreate never desyncs the
# heap key from the published capture. Only a fresh volume generates a new key.
mkdir -p "$SHARE"
if [ -s "$KEYSTORE" ] && [ -s "$CERTSTORE" ] && [ -s "$PCAP" ]; then
  cp "$KEYSTORE" "$KEY"
  cp "$CERTSTORE" "$CERT"
  REUSE_L4=1
else
  "$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout "$KEY" -out "$CERT" -subj "/CN=vulnerable.lab" >/dev/null 2>&1
  cp "$KEY" "$KEYSTORE"
  cp "$CERT" "$CERTSTORE"
  REUSE_L4=
fi

# --- Level 3: symmetric-key decrypt ----------------------------------------
# Encrypt the level-3 flag with the vault passphrase (AES-256-CBC) and publish
# the ciphertext (served by the portal at /flag3.enc). The passphrase LAB_VAULT
# is kept resident in the heap (planted below), so a Heartbleed over-read leaks
# it; only the leaked passphrase decrypts the ciphertext.
#
# OpenSSL 1.0.1f predates `enc -pbkdf2`, so this uses the legacy EVP_BytesToKey
# (MD5) key derivation. A modern openssl decrypts it by adding `-md md5` to
# match (see levels/attack-03-vault-decrypt/solution.md).
mkdir -p "$SHARE"
if printf '%s' "$LAB_FLAG_L3" \
  | "$OPENSSL" enc -aes-256-cbc -salt -k "$LAB_VAULT" -out "$ENC" 2>/dev/null; then
  echo "[*] Level-3 flag encrypted with the vault passphrase -> $ENC (served at /flag3.enc)"
else
  # Don't let a failed encrypt abort boot (set -e): the other levels must still
  # work, and the portal serves 404 for /flag3.enc until the ciphertext exists.
  echo "[!] WARNING: could not encrypt LAB_FLAG_L3; level 3 ciphertext not published." >&2
fi

# --- Level 4: decrypt a captured TLS session -------------------------------
# Record a victim TLS session that carries the flag, so a player who leaks the
# private key (level 4, first half) can decrypt the capture and recover it. A
# throwaway TLS server on a private port uses the SAME key, forced onto an
# RSA-key-exchange cipher (AES128-SHA, no forward secrecy) so the key alone
# decrypts the session. It is killed right after, so LAB_FLAG_L4 never enters the
# heap-resident :4433 server and cannot be leaked directly — only decrypted.
CAP_PORT=4434
if [ -z "${REUSE_L4:-}" ]; then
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
else
  echo "[*] Level-4 key pair and capture reused from the shared volume -> $PCAP"
fi

# Export the private key as raw binary DER so the replay loop can plant it
# verbatim — NUL bytes and all — in the heap. The level-4 player carves it back
# out of the over-read by its DER structure, with no ASCII armor and no text
# encoding to reverse. PKCS#1 ("RSA PRIVATE KEY") DER; the level-4 helper loads
# it to recover the session key and decrypt the capture.
"$OPENSSL" rsa -in "$KEY" -outform DER -out "$DER" 2>/dev/null

# The Heartbleed over-read starts a fixed offset into the request buffer, so the
# first bytes of whatever we plant are always lost. A leading pad absorbs that
# head-loss. The pad length is RANDOMIZED per request (but never below the
# head-loss floor of PAD_MIN), so the secrets land at a different offset in every
# over-read instead of always at the front — you have to actually scan the dump,
# while nothing is ever truncated (difficulty up, reliability unchanged).
PAD_MIN=256
PAD_SPAN=512

# Decoys for levels 2 and 3: extra values in the SAME format as the real session
# token (32 hex) and vault passphrase (vault-<16 hex>). One over-read then shows
# several candidates, so the player must work out which is real — only the live
# token replays to the dashboard, only the real passphrase decrypts flag3.enc.
# Wrong guesses self-correct (401 / bad-decrypt). The decoys unlock nothing.
DSESS1=$("$OPENSSL" rand -hex 16); DSESS2=$("$OPENSSL" rand -hex 16)
DVAULT1="vault-$("$OPENSSL" rand -hex 8)"; DVAULT2="vault-$("$OPENSSL" rand -hex 8)"

# TLS server on port 4433.
"$OPENSSL" s_server -accept "$PORT" -cert "$CERT" -key "$KEY" -WWW &
SERVER_PID=$!

cleanup() { kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup INT TERM

sleep 1

# Plant ALL the leakable secrets in ONE request so a single over-read leaks them
# together: the login credentials (level 1, user=/pass=), the live session token
# among its decoys (level 2, session=), the vault passphrase among its decoys
# (level 3, vault=), and the TLS private key (level 4, the raw binary DER after
# k=). A separate small request would get overwritten in the heap by the big key
# request, so it would rarely leak; keeping everything in one request fixes that.
#
# The real token and passphrase sit at a RANDOM slot among their decoys each
# request (see the case blocks), so there is no "it's always the first one" tell.
# The private key is binary with NUL bytes, which a shell variable ($(...)) would
# silently strip — so it is streamed straight from the file into the request line
# via a pipe (`cat "$DER"`), after the ASCII fields. The `-WWW` server answers the
# GET and closes, so s_client exits cleanly and the single-threaded server is
# never wedged.
rnd3() { echo $(( $(od -An -N1 -tu1 /dev/urandom | tr -d ' ') % 3 )); }
PLANT_INTERVAL=0.5
while kill -0 "$SERVER_PID" 2>/dev/null; do
  padlen=$(( PAD_MIN + $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % PAD_SPAN ))
  PAD=$(printf 'P%.0s' $(seq 1 "$padlen"))
  # real session token at a random position among its two decoys
  case "$(rnd3)" in
    0) SA=$LAB_TOKEN; SB=$DSESS1; SC=$DSESS2 ;;
    1) SA=$DSESS1; SB=$LAB_TOKEN; SC=$DSESS2 ;;
    *) SA=$DSESS1; SB=$DSESS2; SC=$LAB_TOKEN ;;
  esac
  # real vault passphrase at a random position among its two decoys
  case "$(rnd3)" in
    0) VA=$LAB_VAULT; VB=$DVAULT1; VC=$DVAULT2 ;;
    1) VA=$DVAULT1; VB=$LAB_VAULT; VC=$DVAULT2 ;;
    *) VA=$DVAULT1; VB=$DVAULT2; VC=$LAB_VAULT ;;
  esac
  { printf 'GET /?pad=%s&user=%s&pass=%s&session=%s&session=%s&session=%s&vault=%s&vault=%s&vault=%s&k=' \
      "$PAD" "$LAB_USER" "$LAB_PASS" "$SA" "$SB" "$SC" "$VA" "$VB" "$VC"
    cat "$DER"
    printf ' HTTP/1.0\r\n\r\n'
  } | "$OPENSSL" s_client -quiet -connect localhost:"$PORT" >/dev/null 2>&1 || true
  # Plant on a short, steady interval. A freshly-written copy of the secrets must
  # be resident in a heap buffer when the attacker's over-read fires; a long idle
  # gap lets those buffers get reused and the hit rate collapses. ~5 plants/sec
  # keeps a recent copy resident almost always, without pegging a CPU core (the
  # sleep also stops a busy-spin if s_client starts failing instantly).
  sleep "$PLANT_INTERVAL"
done

wait "$SERVER_PID"
