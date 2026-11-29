# How to run the Heartbleed lab

Simple steps to build and run the three containers.

## What you need

- Docker (this project uses colima).
- On an Apple Silicon Mac, colima must have Rosetta on (`vmType: vz`,
  `rosetta: true`) so the amd64 images can build.

## 1. Secrets (automatic — nothing to do)

The servers read fake secrets from `shared/secrets.env` (not in git). You do
**not** need to create it: on the first `docker compose up`, the one-shot
`secrets-init` service generates a unique set for you, so every player gets
their own flags. It won't overwrite an existing file.

To rotate your flags later, or make your own by hand:

```sh
scripts/gen-secrets.sh --force     # replace with a fresh random set
```

## 2. Build the images

```sh
docker compose build
```

The first build is slow because it compiles OpenSSL from source. Later builds
use the cache and are fast.

## 3. Check the versions

```sh
docker compose run --rm vulnerable /opt/openssl-1.0.1f/bin/openssl version
docker compose run --rm patched    /opt/openssl-1.0.1g/bin/openssl version
```

Expected output:

- `OpenSSL 1.0.1f 6 Jan 2014` (vulnerable)
- `OpenSSL 1.0.1g 7 Apr 2014` (patched)

> `patched` is an optional **control** (the Heartbleed fix — no level targets
> it), gated behind a Compose profile so the default build skips its second
> OpenSSL compile. The command above builds it on demand. To run it alongside
> the lab: `docker compose --profile control up`.

## 4. Run the lab

```sh
docker compose up -d
docker compose ps
```

`vulnerable` and `webapp` should be `Up` (`patched` starts only with
`--profile control`). `attacker` runs the Heartbleed attack against
`vulnerable` and then exits.

## 5. See the servers listening

```sh
docker compose logs vulnerable
docker compose logs patched
```

Look for the `ACCEPT` line. It means the TLS server is listening on port 4433.

## 6. Stop the lab

```sh
docker compose down
```

## The CTF portal

The `webapp` service serves a landing site at `http://localhost:8090` with the
level briefs and how-to; its login portal is at `http://localhost:8090/portal`.
The portal checks logins against the same `LAB_USER` / `LAB_PASS` the vulnerable
server keeps in memory. Intended path: leak those credentials from `vulnerable`
with the Heartbleed attacker, then sign in at `/portal` to reveal the flag.

## Notes

- `labnet` is a bridged network so the portal is reachable from the host; the
  lab servers hold only fake secrets.
- `shared/secrets.env` is git-ignored.
