# Solution — Level 3 (instructor reference)

> Keep out of player hands. Reference path + root cause for grading and the report.

## Intended path
1. `docker compose up --build` brings up the lab. At boot the `vulnerable`
   entrypoint encrypts the level-3 flag with the vault passphrase and publishes
   the ciphertext:
   ```sh
   printf '%s' "$LAB_FLAG_L3" \
     | openssl enc -aes-256-cbc -salt -k "$LAB_VAULT" -out /share/flag3.enc
   ```
   `/share/flag3.enc` is mounted read-only into the webapp and served at
   `/flag3.enc`. The passphrase `LAB_VAULT` is planted into the heap as the
   `vault=<LAB_VAULT>` field of the seeder request, so Heartbleed can leak it;
   the flag `LAB_FLAG_L3` itself is only ever present as ciphertext.
2. Attacker runs `python3 heartbleedExploit.py vulnerable` and reads
   `vault=<...>` out of the ASCII column (a few runs, as usual). The seeder
   plants **three** `vault=` values — the real `LAB_VAULT` plus two per-boot
   random decoys (`DVAULT1`/`DVAULT2`), at a random slot each request — so the
   player must try each against `flag3.enc`. Only `LAB_VAULT` decrypts it; a wrong
   passphrase yields a "bad decrypt" error or garbage, so decoys self-correct.
3. Player downloads the ciphertext **to a file**:
   ```bash
   curl -s http://localhost:8090/flag3.enc -o flag3.enc
   ```
4. Player decrypts with the leaked passphrase:
   ```bash
   openssl enc -d -aes-256-cbc -md md5 -k '<LAB_VAULT>' -in flag3.enc
   # CTF_FLAG{vault-...}
   ```

## The `-md md5` gotcha (important)
OpenSSL **1.0.1f** (the vulnerable server, the era of Heartbleed) encrypts with
the legacy `EVP_BytesToKey` key derivation, which defaults to **MD5**. It has no
`-pbkdf2` option at all. A modern `openssl` (1.1.1 / 3.x / 4.x) defaults its
`-k` derivation to **SHA-256**, so decrypting the 1.0.1f ciphertext *without*
`-md md5` silently produces garbage. Adding `-md md5` reproduces the 1.0.1f
derivation and the decrypt succeeds (with a harmless "deprecated key derivation"
warning). This is itself a small period-accurate lesson about OpenSSL's KDF
history; call it out in the walkthrough.

## Root cause / what it teaches
The leaked value is a **symmetric passphrase** — the single secret that protects
a pile of encrypted data at rest. Unlike a session token (level 2), it isn't tied
to one login; whoever reads it out of memory can decrypt *everything* that
passphrase ever protected, offline, forever. The lesson: encryption at rest is
only as safe as the key material, and a TLS memory disclosure leaks key material
as readily as it leaks credentials. Passphrases do not belong in the memory of an
internet-facing service.

## Verifying the flag
The real flag is `LAB_FLAG_L3` in the gitignored `shared/secrets.env`. It exists
on disk only as `flag3.enc` ciphertext, so recovering it proves the player both
leaked the passphrase and used it to decrypt. `./ctf.sh submit attack-03 <flag>`
compares the submission to `LAB_FLAG_L3`.

## Notes for the instructor
- The passphrase and the ciphertext must come from the **same boot**: rotating
  secrets (`gen-secrets.sh --force` + rebuild) changes both together. A player who
  decrypts a stale `flag3.enc` with a fresh passphrase (or vice versa) gets
  garbage — Hint 3 warns about this.
- `-k`/`-salt` writes the standard `Salted__` + 8-byte-salt header, so no IV needs
  to be transmitted; the modern openssl reads the salt back out of the file.
