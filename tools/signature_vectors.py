"""Reproduce the public KOC1 and KOC2 vectors. Requires the Python blake3 package."""

from hashlib import sha256
from itertools import count
import json
import struct

from blake3 import blake3


def chain_word(word, steps):
    for _ in range(steps):
        word = blake3(word).digest()
    return word


def vector(profile, seed):
    starts = [blake3(b"KOC1/start" + bytes([i]), key=seed).digest() for i in range(64)]
    endpoints = b"".join(chain_word(start, 15) for start in starts)
    public_key = blake3(b"KOC1/pk" + endpoints).digest()
    previous = bytes([0xA5]) * 32
    vault_salt = bytes([0x4C]) * 16
    guard = blake3(b"KOC1/link" + vault_salt + previous + public_key).digest()

    if profile == "KOC1":
        transcript = b"Kaspa KOC1 vector 1"
    else:
        # A KOC2 Credit to covenant 22... from covenant 11... at this guard.
        transcript = (
            b"KOC2/pay" + bytes([0x11]) * 32 + guard + previous
            + struct.pack("<QQQB", 100_000_000, 300_000_000, 50_000, 2)
            + bytes([0x22]) * 32
        )

    nonce_key = blake3(b"KOC1/nonce" + transcript, key=seed).digest()
    message_tag = (profile + "/msg").encode("ascii")
    for trial in count():
        sig_salt = blake3(b"KOC1/trial" + struct.pack("<Q", trial), key=nonce_key).digest()
        digest = blake3(message_tag + sig_salt + transcript).digest()
        digits = [int(nibble, 16) for nibble in digest.hex()]
        if sum(digits) == 480:
            break

    words = [chain_word(start, digit) for start, digit in zip(starts, digits)]
    recovered = b"".join(chain_word(word, 15 - digit) for word, digit in zip(words, digits))
    assert recovered == endpoints
    proof = b"".join(words)
    return {
        "profile": profile,
        "seed": seed.hex(),
        "transcript": transcript.hex(),
        "predecessor": previous.hex(),
        "vault_salt": vault_salt.hex(),
        "public_key": public_key.hex(),
        "guard": guard.hex(),
        "counter": trial,
        "sig_salt": sig_salt.hex(),
        "message_digest": digest.hex(),
        "blake3_proof": blake3(proof).hexdigest(),
        "sha256_proof": sha256(proof).hexdigest(),
        "signature": (sig_salt + proof).hex(),
    }


if __name__ == "__main__":
    vectors = [
        vector("KOC1", bytes(range(32))),
        vector("KOC2", bytes(range(32, 64))),
    ]
    print(json.dumps(vectors, indent=2))
