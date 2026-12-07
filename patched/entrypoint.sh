#!/bin/sh
# Start the patched TLS server (the control). Same setup as vulnerable/, so the
# ONLY difference is the OpenSSL version: 1.0.1g fixes Heartbleed, so the same
# secrets sit in memory but a heartbeat over-read leaks nothing.
set -eu

OPENSSL=/opt/openssl-1.0.1g/bin/openssl
PORT=4433
CERT=/tmp/cert.pem
KEY=/tmp/key.pem
DER=/tmp/key.der

# If a command is given (e.g. `openssl version`), run it and stop.
if [ "$#" -gt 0 ]; then
  exec "$@"
fi

# Load this player's secrets (generated once by the `secrets-init` service).
if [ -f /labcfg/secrets.env ]; then
  # shellcheck disable=SC1091
  . /labcfg/secrets.env
fi

# Same leakable material as vulnerable/: it sits in memory, but 1.0.1g won't
# leak it. Planting the IDENTICAL request is what makes this an honest control.
: "${LAB_USER:?LAB_USER not set}"
: "${LAB_PASS:?LAB_PASS not set}"
: "${LAB_TOKEN:?LAB_TOKEN not set}"
: "${LAB_VAULT:?LAB_VAULT not set}"

# Self-signed cert + RSA private key (not part of the bug).
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$KEY" -out "$CERT" -subj "/CN=patched.lab" >/dev/null 2>&1

# Export the key as raw binary DER, exactly as vulnerable/ does, so the planted
# request is byte-for-byte the same shape.
"$OPENSSL" rsa -in "$KEY" -outform DER -out "$DER" 2>/dev/null

PAD_MIN=256
PAD_SPAN=512

# Mirror vulnerable/'s decoys so the two plants are the same shape (only the
# OpenSSL version differs). On the patched build none of this ever leaks anyway.
DSESS1=$("$OPENSSL" rand -hex 16); DSESS2=$("$OPENSSL" rand -hex 16)
DVAULT1="vault-$("$OPENSSL" rand -hex 8)"; DVAULT2="vault-$("$OPENSSL" rand -hex 8)"

# TLS server on port 4433.
"$OPENSSL" s_server -accept "$PORT" -cert "$CERT" -key "$KEY" -WWW &
SERVER_PID=$!

cleanup() { kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup INT TERM

sleep 1

# Same seeder loop as vulnerable/ (randomized pad, session/vault decoys at random
# slots, same binary-key plant via a pipe), so only the OpenSSL version differs.
# 1.0.1g simply never over-reads, so the planted secrets stay in the process.
rnd3() { echo $(( $(od -An -N1 -tu1 /dev/urandom | tr -d ' ') % 3 )); }
PLANT_INTERVAL=0.5
while kill -0 "$SERVER_PID" 2>/dev/null; do
  padlen=$(( PAD_MIN + $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % PAD_SPAN ))
  PAD=$(printf 'P%.0s' $(seq 1 "$padlen"))
  case "$(rnd3)" in
    0) SA=$LAB_TOKEN; SB=$DSESS1; SC=$DSESS2 ;;
    1) SA=$DSESS1; SB=$LAB_TOKEN; SC=$DSESS2 ;;
    *) SA=$DSESS1; SB=$DSESS2; SC=$LAB_TOKEN ;;
  esac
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
  # Same steady cadence as vulnerable/ (~5 plants/sec), so the two controls differ
  # only in OpenSSL version. 1.0.1g never over-reads, so none of this ever leaks.
  sleep "$PLANT_INTERVAL"
done

wait "$SERVER_PID"
