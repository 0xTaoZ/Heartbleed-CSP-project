# Solution — Level 4 (instructor reference)

> Keep out of player hands. Reference path + root cause for grading and the report.

## Intended path
1. `docker compose up --build` brings up the lab. At boot the `vulnerable`
   entrypoint:
   - generates this boot's RSA keypair,
   - stands up a **throwaway** TLS server on a private port (4434) using that key,
     forced onto `AES128-SHA` (`TLS_RSA_WITH_AES_128_CBC_SHA` — RSA key exchange,
     no forward secrecy), while `tcpdump` records the loopback traffic,
   - has a victim client send `GET /account?corp_secret=<LAB_FLAG_L4>` over that
     TLS connection, then kills the throwaway server. The result is written to
     `/share/flag4.pcap` and published by the portal at `/flag4.pcap`.
   - exports the same key as **raw binary DER** (`openssl rsa -outform DER`) and
     plants it as the `k=<binary>` field of the seeder request, so the key sits in
     the heap-resident `:4433` server as literal binary (NUL bytes and all).
   The throwaway server is gone before the main server starts, so `LAB_FLAG_L4`
   never lives in leakable heap — it exists only inside the encrypted capture.
2. Player leaks raw memory (`--raw > leak.bin`) and **carves the DER key by
   structure**. An RSA private key in DER begins `30 82 LL LL 02 01 00` — an outer
   SEQUENCE (`30 82` + 2-byte length) whose first element is `INTEGER 0`
   (`02 01 00`). The length bytes give the exact end, so the carve is
   deterministic. Wrap the carved DER as PEM (`-----BEGIN RSA PRIVATE KEY-----`).
   The ready command is in challenge Hint 1 (pure-Python, runs in the attacker
   image; no openssl needed on the host). The key isn't in every over-read, so it
   may take a few leaks.
3. Player downloads `http://localhost:8090/flag4.pcap`.
4. Player decrypts with the carved key using the `decrypt_capture.py` helper in
   the attacker image (folder-name independent, no host install):
   ```bash
   docker compose run --rm -v "$PWD:/data" -w /data attacker \
     python3 /app/decrypt_capture.py flag4.pcap server.key
   # /account?corp_secret=CTF_FLAG{...}
   ```
   Because the handshake used RSA key exchange, the carved key decrypts the
   client's encrypted pre-master secret, and from that the whole session follows.

   Why a helper instead of `tshark -o uat:rsa_keys` (the way this used to work):
   tshark and ssldump are built against GnuTLS, which now refuses PKCS#1 v1.5 RSA
   decryption as an anti-Bleichenbacher hardening (`tshark` fails with
   `decryption failed: -49 (No certificate was found.)`, ssldump has no key
   option at all). The helper does only the one RSA operation itself with
   `cryptography`, derives the TLS 1.2 master secret, and hands tshark a
   `CLIENT_RANDOM` key-log line — key-log decryption never touches RSA, so tshark
   finishes the job. The lesson is unchanged: the leaked key alone still unlocks a
   recorded non-forward-secret session.

## Why binary DER (the level's point)
The old version of this level leaked the key as a single-line ASCII PEM (newlines
and spaces re-encoded as `~`/`_`), so the player found it with `grep` and reversed
a text transform. That hid the real forensic skill. Here the key is in memory the
way software actually holds it — **binary DER** — so the player has to recognise
it by its ASN.1 structure and carve it byte-exactly out of a 256 KB blob. That is
the realistic version of "pull the private key out of a heap dump", and it is the
adjustment the professor asked for (key loaded as binary, zero bytes and all,
rather than an ASCII giveaway).

Carving notes:
- Signature `30 82 LL LL 02 01 00` matches both PKCS#1 (`RSA PRIVATE KEY`, what we
  plant) and PKCS#8 (`PRIVATE KEY`); the carve in Hint 1 works for either because
  it keys off the shared prefix and reads the length field.
- The plant is PKCS#1 DER (`openssl rsa -outform DER`), so the PEM wrapper is
  `-----BEGIN RSA PRIVATE KEY-----`. `decrypt_capture.py` loads it with
  `cryptography` (which reads PKCS#1 and PKCS#8 alike).
- The binary key lands in the leak right after the literal `k=` of the seeder
  request; the ASCII fields (user/pass/session/vault) sit ahead of it. The leading
  `pad=PPP…` absorbs the over-read's fixed head-loss so the key arrives intact.

## Root cause / what it teaches
Two lessons stacked. First, **a private key in memory is binary, not text** —
recovering it from a leak is a structure-recognition/carving exercise, not a grep.
Second, a stolen TLS private key with a **non-forward-secret cipher** (RSA key
exchange) retroactively decrypts **any recorded session** that used it. This is
the real-world reason Heartbleed was a five-alarm fire: attackers who had been
passively logging traffic could decrypt it all once they leaked the key. The
defensive lesson is **forward secrecy**: an ECDHE/DHE cipher derives a per-session
secret the server key cannot reconstruct, so a later key compromise leaves old
recordings unreadable. (Try re-running the capture with an ECDHE cipher — the same
key no longer decrypts it.)

## Verifying the flag
The real flag is `LAB_FLAG_L4` in the gitignored `shared/secrets.env`. It is only
recoverable by decrypting `flag4.pcap`, which requires the carved private key, so
`./ctf.sh submit attack-04 <flag>` grading proves the player both carved the key
and used it to break the recorded session.

## Notes for the instructor
- Needs `tcpdump` in the `vulnerable` image (capture). The `attacker` image
  carries `python3`, `tshark`, the `cryptography` package and
  `decrypt_capture.py` (carve + decrypt); its Dockerfile installs them.
- The throwaway capture server MUST use `-WWW` (or `-www`): a plain echo-mode
  `s_server` resets the handshake when its stdin is not a tty, producing a
  truncated, undecryptable pcap.
- The key is planted via a pipe (`cat key.der`), not a shell variable, because
  `$(...)` strips the NUL bytes a binary key contains — the whole reason earlier
  body/served-file plant attempts failed to land leakable binary.
