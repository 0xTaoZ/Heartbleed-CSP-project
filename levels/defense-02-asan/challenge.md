# Level 6 — Catch the over-read at build time (`defense-02`)

**Category:** defense · **Points:** 150 · **Target:** build-time (no live server)

## Scenario
Patching after the fact (defense-01) only helps once you *know* about the bug —
and Heartbleed sat in shipped OpenSSL for over two years. Could a build-time
tool have caught it first? Yes. **AddressSanitizer** (ASan) instruments every
memory access and aborts the instant code reads past a heap buffer. Here you
compile the real 1.0.1f heartbeat handler under ASan and watch it catch the
exact over-read that Heartbleed is.

## Your objective
Build `detection/defense-02-asan/heartbeat.c` with AddressSanitizer and run it.
ASan reports a `heap-buffer-overflow` READ on the over-read. Confirm the catch
to earn the flag.

## What you're given
- `detection/defense-02-asan/heartbeat.c` — OpenSSL 1.0.1f's `tls1_process_heartbeat`
  copied **verbatim** from `ssl/t1_lib.c` (with minimal glue so it compiles): it
  trusts the attacker's payload length and copies that many bytes out of the
  request, with no bounds check.
- `detection/defense-02-asan/verify.sh` — compiles it with `-fsanitize=address`
  inside a throwaway `gcc` container, runs it, confirms ASan caught the
  over-read, and reveals your flag. (Needs Docker; no lab server required.)

## Steps
```bash
sh detection/defense-02-asan/verify.sh
```
Or by hand, if you have a compiler:
```bash
cc -fsanitize=address -g detection/defense-02-asan/heartbeat.c -o /tmp/hb && /tmp/hb
#  -> ==ERROR: AddressSanitizer: heap-buffer-overflow ... READ of size 65535
```

## Hints
<details><summary>Hint 1</summary>You don't need the TLS servers for this level — it's pure build-time analysis. Just run the verifier (or compile the C yourself).</details>
<details><summary>Hint 2</summary>ASan catches a <i>read</i>, not a crash: without it the program "succeeds" and silently copies adjacent heap memory — exactly Heartbleed.</details>
<details><summary>Hint 3</summary>The fix is the same bounds check 1.0.1g added: refuse when <code>1 + 2 + payload_len + 16 &gt; record_length</code>. Add it and ASan goes quiet.</details>

## Submitting
```bash
./ctf.sh submit defense-02 'CTF_FLAG{...}'
```
