# Defense levels (`detection/`)

The defense side of the lab: first how you *fix* Heartbleed, then how you'd have
*caught* it before it ever shipped. Each defense level's player-facing brief
lives under `levels/`; the runnable implementation lives here.

| level | here | status |
|-------|------|--------|
| `defense-01` | `defense-01-patch/verify.sh` — run the exploit against the patched 1.0.1g control and prove the over-read is gone | ready |
| `defense-02` | `defense-02-asan/` — AddressSanitizer catches the over-read in OpenSSL 1.0.1f's real heartbeat handler at build time | ready |
| `defense-03` | `defense-03-fuzz/` — a tiny fuzzer finds the over-read automatically under ASan | ready |

Play `defense-01`:

```bash
docker compose up --build -d                     # the lab
docker compose --profile control up -d patched   # the patched control (off by default)
sh detection/defense-01-patch/verify.sh          # prove the fix, reveal the flag
./ctf.sh submit defense-01 'CTF_FLAG{...}'
```

See `levels/defense-01-patch/challenge.md` for the full brief and
`levels/README.md` for the whole progression.
