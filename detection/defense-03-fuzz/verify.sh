#!/bin/sh
# detection/defense-03-fuzz/verify.sh — defense level 3 (fuzzing).
#
# Builds a tiny fuzzer over OpenSSL 1.0.1f's real tls1_process_heartbeat (the
# same verbatim function as defense-02) under AddressSanitizer and runs it. The
# fuzzer generates random records until one
# over-reads and ASan aborts — rediscovering Heartbleed automatically. On a
# confirmed crash it reveals LAB_FLAG_D3.
#
# Needs Docker (compiles in a throwaway gcc image); no lab server required.
# POSIX sh, run from anywhere in the repo.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SRC_DIR="$ROOT/detection/defense-03-fuzz"
SECRETS="$ROOT/shared/secrets.env"
FLAG_VAR=LAB_FLAG_D3

say() { printf '%s\n' "$*"; }

# Build with ASan and fuzz inside a throwaway gcc container. ASan aborts on the
# first over-read; `timeout` is just a safety net. Guard with `|| true`.
out=$(docker run --rm -v "$SRC_DIR":/src:ro gcc:13 \
        sh -c 'gcc -fsanitize=address -g /src/heartbeat_fuzz.c -o /tmp/fuzz && timeout 120 /tmp/fuzz' \
      2>&1 || true)

if printf '%s' "$out" | grep -q 'heap-buffer-overflow'; then
  say "[+] The fuzzer found the over-read on its own — AddressSanitizer aborted:"
  printf '%s\n' "$out" | grep -E 'ERROR: AddressSanitizer|heap-buffer-overflow|READ of size' \
    | head -n 3 | sed 's/^/    /'
else
  say "[-] The fuzzer didn't trip AddressSanitizer. Output tail:"
  printf '%s\n' "$out" | tail -n 8 | sed 's/^/    /'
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
say "[*] Defense 3 complete. Your flag:"
say "    $flag"
say ""
say "    Submit it:  ./ctf.sh submit defense-03 '$flag'"
