# Solution — Level 5 / `defense-01` (instructor reference)

> Keep this out of player hands. It documents the intended defense path and the
> root cause, for grading and for the written report.

## Intended path
1. Bring up the patched control: `docker compose --profile control up -d patched`.
2. Run `attacker/heartbleedExploit.py` against both servers:
   - `vulnerable` (1.0.1f) returns tens of KB of heap holding the planted
     `user=` / `pass=` / `session=` / `keypem=` fields.
   - `patched` (1.0.1g) returns `Total leaked memory collected: 0 bytes.` — the
     malformed heartbeat is dropped, so there is no response to collect.
3. Run `detection/defense-01-patch/verify.sh`. It:
   - confirms the `patched` service is actually running, so "no leak" cannot
     just mean "server down" (that would be a false pass),
   - confirms `vulnerable` leaks a planted marker (`keypem=`), retrying a few
     times because a secret is not in every over-read,
   - confirms `patched` does NOT leak that marker,
   - then prints `LAB_FLAG_D1`.
4. `./ctf.sh submit defense-01 '<flag>'`.

## Root cause / what it teaches
Heartbleed (CVE-2014-0160) is a missing bounds check in OpenSSL's TLS/DTLS
heartbeat handler. 1.0.1f copies `payload` bytes from the request into the
response using the *attacker-supplied* length, without checking it against the
bytes actually received, so the response is padded out with adjacent heap
memory. 1.0.1g adds the guard in `tls1_process_heartbeat` /
`dtls1_process_heartbeat`:

```c
if (1 + 2 + payload + 16 > s->s3->rrec.length)
    return 0;   /* discard a heartbeat that claims more than it sent */
```

Same feature, same code path, one guard. That is why the identical exploit
leaks from 1.0.1f and gets nothing from 1.0.1g: the first and cheapest defense
is simply running a fixed build. defense-02 (build-time detection with
AddressSanitizer) and defense-03 (fuzzing) show how you would have *caught* the
missing check before it ever shipped.

## Verifying the flag
`ctf.sh submit defense-01 <guess>` compares `<guess>` against `LAB_FLAG_D1` in
`shared/secrets.env`. That is the same value `verify.sh` prints on success.
