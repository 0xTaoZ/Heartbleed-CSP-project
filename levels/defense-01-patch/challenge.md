# Level 5 — Swap in the patch and prove the leak is gone (`defense-01`)

**Category:** defense · **Points:** 100 · **Target:** `patched` (OpenSSL 1.0.1g)

## Scenario
You spent four levels tearing secrets out of the vulnerable server's memory.
Now you're on the other side of the fence. The fix for Heartbleed shipped in
OpenSSL **1.0.1g** — one version newer than the vulnerable build, the same code,
one added bounds check. Your job is to prove the fix actually works: that the
*exact same* exploit that gutted `vulnerable` comes back empty-handed against
`patched`.

## Your objective
Run the same Heartbleed over-read against the patched 1.0.1g server, show it
leaks **nothing** while the vulnerable server still leaks, and claim the flag.

## What you're given
- `patched` — an OpenSSL **1.0.1g** server, identical to `vulnerable` except for
  the version. It keeps the same secrets in memory; it just won't hand them out.
  It's the lab's *control*, so it is gated behind a compose profile and is not
  started by default.
- `attacker/heartbleedExploit.py` — the same client from the attack levels. It
  takes the target host as an argument, so you can point it at either server.
- `detection/defense-01-patch/verify.sh` — a checker that runs the exploit
  against both servers, confirms `vulnerable` leaks and `patched` doesn't, and
  reveals your flag.

## Steps
> Assumes the lab is already up (`docker compose up --build -d`).
```bash
# 1. start the patched control (it is off by default)
docker compose --profile control up -d patched

# 2. run the SAME exploit against each server and compare
docker compose run --rm -T attacker python3 heartbleedExploit.py vulnerable | less
#    -> planted memory: user=, pass=, session=, the PEM key ...
docker compose run --rm -T attacker python3 heartbleedExploit.py patched | less
#    -> "Total leaked memory collected: 0 bytes." the heartbeat is refused.

# 3. prove it and earn the flag
sh detection/defense-01-patch/verify.sh
```

## Hints
<details><summary>Hint 1</summary>The patched server isn't running until you bring up the <code>control</code> profile: <code>docker compose --profile control up -d patched</code>.</details>
<details><summary>Hint 2</summary>Point the exploit at a host by name: <code>... heartbleedExploit.py patched</code>. Same malformed heartbeat, different server.</details>
<details><summary>Hint 3</summary>1.0.1g still supports the heartbeat extension — it just checks that the claimed payload length fits the bytes actually received before copying. The malformed request is dropped, so you get no response at all.</details>

## Submitting
```bash
./ctf.sh submit defense-01 'CTF_FLAG{...}'
```
