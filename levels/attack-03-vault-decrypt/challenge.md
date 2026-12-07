# Level 3 — Crack the vault with a leaked passphrase

**Category:** attack · **Points:** 300 · **Target:** `vulnerable` (OpenSSL 1.0.1f, port 4433)

## Scenario
Not every secret Secure Corp holds is a login. Their ops team keeps a small
**encrypted vault** — a blob of AES ciphertext anyone is allowed to download,
because without the passphrase it's just noise. The passphrase is supposed to
live only in an operator's head.

It doesn't. A tool on the vulnerable server unlocks that vault on a loop, so the
**passphrase is sitting in the server's memory** — right next to everything else
you've been leaking.

## Your objective
Leak the vault **passphrase** out of the vulnerable TLS server with Heartbleed
(CVE-2014-0160), download the published ciphertext `flag3.enc`, and **decrypt it
with the passphrase** to recover the flag inside.

## What you're given
- `vulnerable` — OpenSSL 1.0.1f TLS server on `vulnerable:4433`. It keeps the
  vault passphrase resident in its heap (leak it with Heartbleed).
- `webapp` — the portal at <http://localhost:8090>; it serves the ciphertext at
  <http://localhost:8090/flag3.enc>. The ciphertext is public — only the
  passphrase decrypts it.
- `attacker` — the Heartbleed client (`heartbleedExploit.py`).

## Steps
> Assumes the lab is already up. If not, see [docs/how-to-run.md](../../docs/how-to-run.md).
```bash
# 1. leak memory and read the vault passphrases out of it
docker compose run --rm attacker python3 heartbleedExploit.py vulnerable
#    scan the ASCII column for vault=<passphrase> — run it a few times
#    heads up: you'll see SEVERAL vault= values — only one actually decrypts;
#    the rest are decoys. Try each until the plaintext comes out clean.

# 2. download the published ciphertext (save it to a FILE with -o)
curl -s http://localhost:8090/flag3.enc -o flag3.enc

# 3. decrypt it with a leaked passphrase (see Hint 2 for the exact flags)
openssl enc -d -aes-256-cbc -md md5 -k '<leaked-passphrase>' -in flag3.enc
#    wrong passphrase -> error or garbage; the real one -> the flag as plaintext
```

## Hints
<details><summary>Hint 1</summary>The values you want look like <code>vault=vault-xxxxxxxx</code> in the ASCII column. The part after <code>vault=</code> is a passphrase — <b>not</b> the flag itself. The heap holds <b>several</b> and only one decrypts <code>flag3.enc</code>; a wrong one gives a "bad decrypt" error or garbage, so just try each until the plaintext is clean.</details>
<details><summary>Hint 2</summary>The ciphertext was produced by OpenSSL 1.0.1f, which predates <code>-pbkdf2</code>: it used the old MD5-based key derivation. A modern <code>openssl</code> must be told to match it with <code>-md md5</code>, or the decrypt returns garbage. Full command: <code>openssl enc -d -aes-256-cbc -md md5 -k '&lt;passphrase&gt;' -in flag3.enc</code> (the "deprecated key derivation" warning is expected).</details>
<details><summary>Hint 3</summary>Make sure you actually saved the ciphertext to a file: <code>curl -s http://localhost:8090/flag3.enc -o flag3.enc</code>. Decrypting a page you forgot to save, or an old copy from a previous boot, gives garbage — the passphrase and ciphertext must be from the same boot.</details>

## Submitting
```bash
./ctf.sh submit attack-03 'CTF_FLAG{...}'
```
