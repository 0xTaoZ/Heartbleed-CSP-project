# syntax=docker/dockerfile:1

# attacker: a minimal Python 3 box for the Heartbleed client (added later).
# It does not get the secrets on purpose.
FROM python:3.12-slim

WORKDIR /app

# tshark lets the player decrypt the level-4 pcap with the leaked private key.
RUN set -eux; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark; \
    rm -rf /var/lib/apt/lists/*

# Standard library only, no third-party packages.
COPY requirements.txt ./
COPY heartbleedExploit.py ./

CMD ["python3", "heartbleedExploit.py", "vulnerable"]