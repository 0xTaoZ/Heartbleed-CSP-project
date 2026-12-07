#!/bin/sh
# detection/defense-01-patch/verify.sh — defense level 1 (patch swap).
#
# Proves the Heartbleed over-read is really gone once you swap OpenSSL 1.0.1f
# for the patched 1.0.1g build: it runs the SAME exploit against both servers
# and checks that `vulnerable` leaks planted memory while `patched` returns
# nothing. On success it reveals this level's flag (LAB_FLAG_D1).
#
# Prerequisites — the lab is up and the patched control is running:
#   docker compose up --build -d
#   docker compose --profile control up -d patched
#
# POSIX sh, run from anywhere in the repo.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SECRETS="$ROOT/shared/secrets.env"
MARKER='session='         # a planted field that only a real over-read exposes.
                          # session= is used (not keypem=) because it is planted
                          # by the seeder today AND survives the planned switch to
                          # leaking the private key as raw binary (field k=), where
                          # the ASCII keypem= field no longer exists.
FLAG_VAR=LAB_FLAG_D1

cd "$ROOT"

say() { printf '%s\n' "$*"; }

# Run the exploit against a target and emit the raw leaked bytes on stdout
# (its status output goes to stderr, which we drop).
leak() { docker compose run --rm -T attacker python3 heartbleedExploit.py "$1" --raw 2>/dev/null; }

# 1. The patched control must actually be running, or "no leak" would just mean
#    "server down" — a false pass. Require it up before judging anything.
if ! docker compose ps patched 2>/dev/null | grep -Eq 'running|healthy|Up'; then
  say "[!] The patched server isn't running."
  say "    Start the control first:  docker compose --profile control up -d patched"
  exit 1
fi

# 2. vulnerable must leak the planted marker. A secret isn't in every over-read,
#    so retry a few times before giving up.
vuln_leaks=0
i=1
while [ "$i" -le 3 ]; do
  if leak vulnerable | grep -a -q "$MARKER"; then vuln_leaks=1; break; fi
  i=$((i + 1))
done
if [ "$vuln_leaks" -ne 1 ]; then
  say "[!] Couldn't confirm the leak on 'vulnerable'. Is the lab up? (docker compose up -d)"
  exit 1
fi
say "[+] vulnerable (1.0.1f): the over-read leaked planted memory ('$MARKER' seen)."

# 3. patched must NOT leak the marker, even though it holds the same secrets.
if leak patched | grep -a -q "$MARKER"; then
  say "[-] patched (1.0.1g) still leaked memory — that should not happen. Check the build."
  exit 1
fi
say "[+] patched (1.0.1g): the same exploit returned no over-read. The bug is fixed."

# 4. Earned: reveal the flag. (Honour system — secrets.env is on your own disk;
#    the point is to have actually run and seen the difference above.)
flag=$(grep -E "^[[:space:]]*$FLAG_VAR=" "$SECRETS" 2>/dev/null | tail -n1 | cut -d= -f2-)
flag=${flag%\"}; flag=${flag#\"}; flag=${flag%\'}; flag=${flag#\'}
if [ -z "$flag" ]; then
  say "[!] $FLAG_VAR is not set in $SECRETS (see shared/secrets.env.example)."
  exit 1
fi
say ""
say "[*] Defense 1 complete. Your flag:"
say "    $flag"
say ""
say "    Submit it:  ./ctf.sh submit defense-01 '$flag'"
