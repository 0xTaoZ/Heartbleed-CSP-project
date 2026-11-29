# Solution — Level 6 / `defense-02` (instructor reference)

> Keep this out of player hands.

## Intended path
1. `sh detection/defense-02-asan/verify.sh` (or compile `heartbeat.c` with
   `-fsanitize=address` and run it).
2. AddressSanitizer aborts with `heap-buffer-overflow ... READ of size 65535`
   in `tls1_process_heartbeat`, at the `memcpy` that copies `payload` bytes out
   of a 4-byte record.
3. The verifier confirms the ASan report and prints `LAB_FLAG_D2`.
4. `./ctf.sh submit defense-02 '<flag>'`.

## Root cause / what it teaches
`heartbeat.c` compiles OpenSSL 1.0.1f's `tls1_process_heartbeat` verbatim:
`payload` is read from the attacker-supplied request (its 2-byte length field)
and used as the `memcpy` length with no check against `s->s3->rrec.length`, so
the copy reads past the record buffer into adjacent heap. ASan's shadow memory
flags the first out-of-bounds byte and aborts — turning a silent information
leak into a loud, early failure.

This is the "shift left" lesson: the same bug defense-01 fixes by upgrading could
have been caught before release by running the test suite under ASan (or
Valgrind / MemorySanitizer). The real fix is still the bounds check 1.0.1g added;
ASan is how you would have *found* the missing check.

## Verifying the flag
`ctf.sh submit defense-02 <guess>` compares against `LAB_FLAG_D2` in
`shared/secrets.env` — the same value `verify.sh` prints on a confirmed catch.
