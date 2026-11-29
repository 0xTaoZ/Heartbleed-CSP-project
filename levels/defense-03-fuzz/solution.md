# Solution — Level 7 / `defense-03` (instructor reference)

> Keep this out of player hands.

## Intended path
1. `sh detection/defense-03-fuzz/verify.sh` (or compile `heartbeat_fuzz.c` with
   `-fsanitize=address` and run it).
2. Within a few iterations the fuzzer generates a record whose claimed payload
   length exceeds the bytes it carries; the parser over-reads and ASan aborts
   with `heap-buffer-overflow ... READ`.
3. The verifier confirms the crash and prints `LAB_FLAG_D3`.
4. `./ctf.sh submit defense-03 '<flag>'`.

## Root cause / what it teaches
Same real 1.0.1f function as defense-02, found a different way: instead of hand-crafting the
trigger, the fuzzer mutates the input (random records with a length field biased
large) and the sanitizer catches the first over-read. This is the
automated-discovery lesson — fuzzing plus a sanitizer finds memory-safety bugs
without anyone knowing the exploit in advance.

The harness here is deliberately minimal and dependency-free (a plain loop +
ASan) so it runs anywhere with a compiler. Production fuzzing is coverage-guided
(libFuzzer, AFL++) and runs continuously under services like OSS-Fuzz; that is
how this class of bug is caught in OpenSSL today. A natural extension is to port
the harness to a `LLVMFuzzerTestOneInput` libFuzzer target.

## Verifying the flag
`ctf.sh submit defense-03 <guess>` compares against `LAB_FLAG_D3` in
`shared/secrets.env` — the same value `verify.sh` prints on a confirmed crash.
