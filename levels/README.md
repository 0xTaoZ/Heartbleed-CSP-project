# CTF levels

Each level is a self-contained folder under `levels/`. The game controller
`ctf.sh` (repo root) reads these folders — add a level by copying `_template/`,
nothing else needs to change.

## Anatomy of a level
```
levels/<category>-<nn>-<slug>/
├── level.env      # manifest: id, title, category, points, target, flag var, status
├── challenge.md   # player-facing brief (objective, hints, how to submit)
└── solution.md    # instructor-only reference path + root cause
```

Real flags never live in git. `level.env` only names the variable
(`LEVEL_FLAG_VAR`) that holds the flag inside the gitignored
`shared/secrets.env`; `ctf.sh submit` grades against that value.

## Controller
```bash
./ctf.sh levels              # list every level + status
./ctf.sh brief  attack-01    # print a level's challenge brief
./ctf.sh submit attack-01 F  # grade a flag submission
./ctf.sh solution attack-01  # instructor: print the reference solution
```

## Progression

### Attack (3 core + 1 bonus)
| # | id | objective | leaks from | status |
|---|----|-----------|-----------|--------|
| 1 | `attack-01` | Leak portal **login credentials**, sign in, read the flag | `vulnerable` heap | **ready** |
| 2 | `attack-02` | Hijack a victim's live **session token**, replay it to the dashboard (no login) | `vulnerable` heap | **ready** |
| 3 | `attack-03` | Leak a **vault passphrase**, decrypt the portal's published ciphertext | `vulnerable` heap | **ready** |
| 4 | `attack-04` | Carve the **binary private key**, decrypt a captured victim TLS session | `vulnerable` heap + pcap | **ready · bonus** |

> **`attack-04` is a bonus (extra-credit) level.** It's the hardest attack
> (binary DER carve + packet decryption) and is excluded from the required path
> so the core lab fits a ~1–2h novice benchmark. `ctf.sh` scores it on a separate
> "+points" line and the core-complete banner fires without it.

### Defense (several levels)
| id | objective | status |
|----|-----------|--------|
| `defense-01` | Swap in **patched** OpenSSL 1.0.1g and show the leak is gone | **ready** |
| `defense-02` | **Detect** the bug at build time (AddressSanitizer on the heartbeat parser) | **ready** |
| `defense-03` | **Fuzz** the heartbeat parser to find the over-read automatically | **ready** |

The attack levels escalate the *value* of what Heartbleed leaks and the *skill*
to use it (credentials → a live session token → a symmetric vault passphrase →
carving the raw binary private key to decrypt captured traffic); the defense
levels walk from "patch it" to "catch it automatically": patch it (defense-01),
catch it at build time with AddressSanitizer (defense-02), and find it
automatically by fuzzing (defense-03). All three are ready.
