#!/bin/sh
# detection/defense-02-asan/verify.sh — defense level 2 (build-time detection).
#
# Compiles OpenSSL 1.0.1f's real tls1_process_heartbeat (verbatim, with minimal
# glue) under AddressSanitizer and runs it. ASan catches the over-read (a heap-buffer-overflow
# READ) that Heartbleed is. On a confirmed catch it reveals LAB_FLAG_D2.
#
# Needs Docker (compiles in a throwaway gcc image); no lab server required.
# POSIX sh, run from anywhere in the repo.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SRC_DIR="$ROOT/detection/defense-02-asan"
SECRETS="$ROOT/shared/secrets.env"
FLAG_VAR=LAB_FLAG_D2

say() { printf '%s\n' "$*"; }

# Build with ASan and run inside a throwaway gcc container. ASan exits non-zero
# on the over-read, so guard with `|| true` and judge by the output.
out=$(docker run --rm -v "$SRC_DIR":/src:ro gcc:13 \
        sh -c 'gcc -fsanitize=address -g /src/heartbeat.c -o /tmp/hb && /tmp/hb' \
      2>&1 || true)

if printf '%s' "$out" | grep -q 'heap-buffer-overflow'; then
  say "[+] AddressSanitizer caught the over-read at build time:"
  printf '%s\n' "$out" | grep -E 'ERROR: AddressSanitizer|heap-buffer-overflow|READ of size' \
    | head -n 3 | sed 's/^/    /'
else
  say "[-] AddressSanitizer did not report an over-read. Output was:"
  printf '%s\n' "$out" | sed 's/^/    /'
  say "[!] Is Docker running? The verifier compiles in a gcc container."
  exit 1
fi

flag=$(grep -E "^[[:space:]]*$FLAG_VAR=" "$SECRETS" 2>/dev/null | tail -n1 | cut -d= -f2-)
flag=${flag%\"}; flag=${flag#\"}; flag=${flag%\'}; flag=${flag#\'}
if [ -z "$flag" ]; then
  say "[!] $FLAG_VAR is not set in $SECRETS (see shared/secrets.env.example)."
  exit 1
fi
say ""
say "[*] Defense 2 complete. Your flag:"
say "    $flag"
say ""
say "    Submit it:  ./ctf.sh submit defense-02 '$flag'"
