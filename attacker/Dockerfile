# syntax=docker/dockerfile:1

# attacker: a minimal Python 3 box for the Heartbleed client (added later).
# It does not get the secrets on purpose.
FROM python:3.12-slim

WORKDIR /app

# tshark dissects the level-4 capture and decrypts it from a key-log line.
RUN set -eux; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark; \
    rm -rf /var/lib/apt/lists/*

# The exploit client itself is standard-library only; the level-4 decrypt helper
# (decrypt_capture.py) needs `cryptography` for one RSA private-key operation.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY heartbleedExploit.py ./
COPY decrypt_capture.py ./

CMD ["python3", "heartbleedExploit.py", "vulnerable"]