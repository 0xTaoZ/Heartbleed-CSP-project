# Level 4 — Decrypt a captured TLS session with the stolen key

**Category:** attack · **Points:** 400 · **Target:** `vulnerable` (OpenSSL 1.0.1f, port 4433)

## Scenario
In level 2 you stole the server's TLS **private key** and shrugged — the portal
re-encrypts its traffic on every connection, so what's one key worth? This is
what it's worth. Someone kept a **packet capture** of a victim's encrypted
session to the server. The session used RSA key exchange — no forward secrecy —
so the very key you leaked is enough to **decrypt the whole conversation after
the fact**. The victim's secret is sitting in that capture in plaintext, waiting
for the key.

## Your objective
Leak the server's private key with Heartbleed (as in level 2), download the
published capture `flag4.pcap`, and **decrypt it with the key** to read the
victim's secret. The flag is inside the decrypted session.

## What you're given
- `vulnerable` — OpenSSL 1.0.1f TLS server on `vulnerable:4433`. Its private key
  is resident in heap memory (leak it with Heartbleed), and at boot it recorded
  one victim session into `flag4.pcap`.
- `webapp` — the portal at <http://localhost:8090>; it serves the capture at
  <http://localhost:8090/flag4.pcap>. The ciphertext is public — only the key
  decrypts it.
- `attacker` — the Heartbleed client (`heartbleedExploit.py`) **and** `tshark`,
  ready to decrypt the capture.

## Approach
> Assumes the lab is already up. If not, see [docs/how-to-run.md](../../docs/how-to-run.md).

1. Leak the server's private key and carve it out — the same move as level 2 (raw
   leak → find the one-line PEM → reverse the `~`/`_` encoding → verify).
2. Download the published capture of the victim's session from the portal.
3. Decrypt the capture with the stolen key and read the victim's HTTP request —
   the flag is a query parameter in it. `tshark` is in the attacker image, or use
   Wireshark's GUI.

Stuck on the exact commands? Unfold the hints below.

## Hints
<details><summary>Hint 1</summary>This level reuses level 2: get the server's private key first. Leak raw memory and carve the one-line PEM, reversing the <code>~</code>/<code>_</code> encoding — e.g. <code>... --raw > leak.bin</code> then <code>tr -c '[:print:]' '\n' &lt; leak.bin | grep -oE 'keypem=-----BEGIN_PRIVATE_KEY-----[^ ]*-----END_PRIVATE_KEY-----' | head -1 | sed 's/^keypem=//' | tr '~_' '\n ' > server.key</code>.</details>
<details><summary>Hint 2</summary>The capture decrypts with the key <b>alone</b> because the session used RSA key exchange (cipher <code>TLS_RSA_WITH_AES_128_CBC_SHA</code>) — there is no forward secrecy to stop you.</details>
<details><summary>Hint 3</summary>Download the capture (<code>curl -s http://localhost:8090/flag4.pcap -o flag4.pcap</code>), then decrypt it with the key using <code>tshark</code> from the attacker image — no host install needed. From the folder holding <code>flag4.pcap</code> and <code>server.key</code>: <code>docker compose run --rm -v "$PWD:/data" -w /data attacker tshark -r flag4.pcap -o 'uat:rsa_keys:"server.key",""' -d tcp.port==4434,tls -Y http.request -T fields -e http.request.uri</code>. Prefer a GUI? Open the pcap in Wireshark → <i>Preferences → Protocols → TLS → RSA keys list</i>, add <code>server.key</code>, then filter on <code>http</code>.</details>
<details><summary>Hint 4</summary>The victim's secret is in the decrypted HTTP request line, as a query parameter: <code>corp_secret=CTF_FLAG{...}</code>.</details>

## Submitting
```bash
./ctf.sh submit attack-04 'CTF_FLAG{...}'
```
