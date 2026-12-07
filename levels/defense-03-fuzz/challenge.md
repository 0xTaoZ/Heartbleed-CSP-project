# Level 7 — Find the over-read automatically by fuzzing (`defense-03`)

**Category:** defense · **Points:** 200 · **Target:** build-time (no live server)

## Scenario
defense-02 caught the bug with a sanitizer — but only because *you* ran the one
malformed input that triggers it. What if nobody knew the magic input? That's
what **fuzzing** is for: generate a flood of malformed inputs automatically and
let a sanitizer catch the one that breaks. Here a tiny fuzzer throws random
heartbeat records at the same vulnerable parser until AddressSanitizer trips —
rediscovering Heartbleed with no prior knowledge of the bug.

## Your objective
Build and run `detection/defense-03-fuzz/heartbeat_fuzz.c` under AddressSanitizer
and watch the fuzzer find an over-read on its own. Confirm the crash to earn the
flag.

## What you're given
- `detection/defense-03-fuzz/heartbeat_fuzz.c` — the same verbatim OpenSSL 1.0.1f
  `tls1_process_heartbeat` as defense-02, plus a minimal, dependency-free fuzzing
  loop that generates random heartbeat records.
- `detection/defense-03-fuzz/verify.sh` — compiles it with `-fsanitize=address`
  in a throwaway `gcc` container, runs it, confirms the fuzzer tripped ASan, and
  reveals your flag. (Needs Docker; no lab server required.)

## Steps
```bash
sh detection/defense-03-fuzz/verify.sh
```
Or by hand:
```bash
cc -fsanitize=address -g detection/defense-03-fuzz/heartbeat_fuzz.c -o /tmp/fuzz && /tmp/fuzz
#  -> ==ERROR: AddressSanitizer: heap-buffer-overflow ... READ of size ...
```

## Hints
<details><summary>Hint 1</summary>No server needed — it's all build-time. The fuzzer generates its own inputs; you just compile with ASan and run.</details>
<details><summary>Hint 2</summary>The fuzzer biases the 2-byte length field toward large values, so a record that "claims more than it carries" shows up within a handful of iterations.</details>
<details><summary>Hint 3</summary>This is a toy fuzzer. The real-world versions are coverage-guided (libFuzzer, AFL++) and run continuously — that's how OSS-Fuzz keeps finding bugs like this in OpenSSL.</details>

## Submitting
```bash
./ctf.sh submit defense-03 'CTF_FLAG{...}'
```
