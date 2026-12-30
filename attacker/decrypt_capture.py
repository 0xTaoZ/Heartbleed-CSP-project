#!/usr/bin/env python3
"""Decrypt the level-4 TLS capture with a leaked RSA private key.

tshark and ssldump are built against GnuTLS, which no longer lets you hand it an
RSA private key to decrypt a captured TLS session directly -- modern GnuTLS
refuses the PKCS#1 v1.5 RSA decryption as an anti-Bleichenbacher hardening. But
the private key is only needed for one step of an RSA key exchange: recovering
the 48-byte pre-master secret the client encrypted to the server. We do that one
RSA operation here, derive the TLS 1.2 master secret with the PRF, and hand
tshark a ``CLIENT_RANDOM`` key-log line instead. tshark then decrypts the records
happily, because key-log decryption never touches RSA.

The lesson is unchanged: the leaked key still unlocks the recorded,
non-forward-secret session. We only route around a tool limitation, we do not
weaken it -- a forward-secret (ECDHE) session would still be unrecoverable
because there would be no RSA-encrypted pre-master secret to decrypt.

The second argument may be a private key (PEM or DER) *or* a raw Heartbleed leak.
A leak often carries more than one RSA key from the server's heap, so rather than
trust the first blob that looks like a key, we carve every candidate and keep the
one whose public modulus matches the certificate in the capture -- the standard
check before blaming the decrypt step.

Usage:
    decrypt_capture.py <capture.pcap> <private_key.pem | leak.bin>

Prints the decrypted HTTP request URI; the flag is a query parameter in it.
"""
import hashlib
import hmac
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import (
    load_der_private_key,
    load_pem_private_key,
)
from cryptography.x509 import load_der_x509_certificate

# The capture is loopback traffic on a non-standard port; tell tshark to dissect
# it as TLS.
DECODE_AS = "tcp.port==4434,tls"


def tshark_fields(pcap, display_filter, field):
    """Return a dissected handshake field. tshark parses fine; it only refuses
    to *decrypt* with an RSA key, which is the step we handle ourselves."""
    out = subprocess.run(
        ["tshark", "-r", pcap, "-d", DECODE_AS,
         "-Y", display_filter, "-T", "fields", "-e", field],
        capture_output=True, text=True, check=True,
    ).stdout
    return [value.replace(":", "") for value in out.split() if value]


def server_cert_modulus(pcap):
    """Public modulus of the server certificate in the capture's ServerHello."""
    certs = tshark_fields(pcap, "tls.handshake.type==11", "tls.handshake.certificate")
    if not certs:
        return None
    # tshark joins multiple certificates with commas; the server's is first.
    der = bytes.fromhex(certs[0].split(",")[0])
    return load_der_x509_certificate(der).public_key().public_numbers().n


def candidate_keys(path):
    """Load RSA private keys from a key file or carve them from a raw leak."""
    data = open(path, "rb").read()
    for loader in (load_pem_private_key, load_der_private_key):
        try:
            return [loader(data, password=None)]
        except Exception:
            pass
    # Not a bare key file: treat it as a heap leak and carve every PKCS#1
    # ("RSA PRIVATE KEY") DER structure -- SEQUENCE (0x30 0x82 len len) whose
    # first element is the version INTEGER 0 (0x02 0x01 0x00).
    keys, seen = [], set()
    i = 0
    while True:
        j = data.find(b"\x30\x82", i)
        if j < 0:
            break
        if data[j + 4:j + 7] == b"\x02\x01\x00":
            end = j + 4 + data[j + 2] * 256 + data[j + 3]
            if end <= len(data):
                try:
                    key = load_der_private_key(data[j:end], password=None)
                    modulus = key.public_key().public_numbers().n
                    if modulus not in seen:
                        seen.add(modulus)
                        keys.append(key)
                except Exception:
                    pass
        i = j + 1
    return keys


def tls12_prf(secret, label, seed, length):
    """TLS 1.2 PRF (RFC 5246 section 5) using SHA-256, the hash this cipher
    suite (TLS_RSA_WITH_AES_128_CBC_SHA) uses for the PRF."""
    seed = label + seed
    output = b""
    a = seed
    while len(output) < length:
        a = hmac.new(secret, a, hashlib.sha256).digest()
        output += hmac.new(secret, a + seed, hashlib.sha256).digest()
    return output[:length]


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: decrypt_capture.py <capture.pcap> <private_key.pem | leak.bin>")
    pcap, keyfile = sys.argv[1], sys.argv[2]

    epms = tshark_fields(pcap, "tls.handshake.type==16", "tls.handshake.epms")
    client_random = tshark_fields(pcap, "tls.handshake.type==1", "tls.handshake.random")
    server_random = tshark_fields(pcap, "tls.handshake.type==2", "tls.handshake.random")
    if not (epms and client_random and server_random):
        sys.exit("capture has no RSA key-exchange handshake to decrypt")

    encrypted_premaster = bytes.fromhex(epms[0])
    client_random = bytes.fromhex(client_random[0])
    server_random = bytes.fromhex(server_random[0])

    # Pick the key that actually belongs to this session: its public modulus has
    # to match the server certificate in the capture. A leak may hand us several.
    want = server_cert_modulus(pcap)
    candidates = candidate_keys(keyfile)
    if want is not None:
        candidates = [k for k in candidates
                      if k.public_key().public_numbers().n == want]
    if not candidates:
        sys.exit("no leaked key matches the server certificate in the capture")
    key = candidates[0]

    premaster = key.decrypt(encrypted_premaster, padding.PKCS1v15())
    master = tls12_prf(premaster, b"master secret",
                       client_random + server_random, 48)

    keylog = "/tmp/l4-keylog.txt"
    with open(keylog, "w") as handle:
        handle.write("CLIENT_RANDOM %s %s\n" % (client_random.hex(), master.hex()))

    result = subprocess.run(
        ["tshark", "-r", pcap, "-d", DECODE_AS,
         "-o", "tls.keylog_file:" + keylog,
         "-Y", "http.request", "-T", "fields", "-e", "http.request.uri"],
        capture_output=True, text=True, check=True,
    )
    sys.stdout.write(result.stdout)


if __name__ == "__main__":
    main()
