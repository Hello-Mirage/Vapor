"""
OCTO Keygen — Layer 3 of 8
─────────────────────────────────────────────────────────────────
Deterministic Ed25519 identity generation.

Changes adopted:
To prevent private key leakage via shared words, the mnemonic words
now strictly encode the 32-byte Public Key (Tor ID).
The private seed is securely generated and kept in the local Vault.
─────────────────────────────────────────────────────────────────
"""

import hashlib
import base64
import struct
import secrets
import os

from mnemonic import Mnemonic
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, PrivateFormat, NoEncryption
)


WORDLIST_LANG   = "english"
TOR_VERSION     = b"\x03"

# ── Cryptography ───────────────────────────────────────────────────

def generate_seed() -> bytes:
    """Generate 32-byte truly random seed."""
    return secrets.token_bytes(32)

def seed_to_keypair(seed: bytes) -> tuple[bytes, bytes]:
    """32-byte seed → (private_key_bytes, public_key_bytes)"""
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    public_key  = private_key.public_key()

    priv_bytes = private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_bytes  = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)

    return priv_bytes, pub_bytes

def pubkey_to_onion(pub_bytes: bytes) -> str:
    """Ed25519 public key → Tor v3 .onion address."""
    version  = TOR_VERSION
    checksum = hashlib.sha3_256(
        b".onion checksum" + pub_bytes + version
    ).digest()[:2]

    payload  = pub_bytes + checksum + version
    onion    = base64.b32encode(payload).decode().lower().rstrip("=")
    return onion + ".onion"

# ── Mnemonic (Public Key Encoding) ─────────────────────────────────

def pubkey_to_words(pubkey: bytes) -> list[str]:
    """Encode a 32-byte Public Key into 24 BIP-39 words."""
    mnemo = Mnemonic(WORDLIST_LANG)
    words_str = mnemo.to_mnemonic(pubkey)
    return words_str.split()

def words_to_pubkey(words: list[str]) -> bytes:
    """Decode 24 BIP-39 words back into a 32-byte Public Key."""
    mnemo = Mnemonic(WORDLIST_LANG)
    words_str = " ".join(words).strip()
    if not mnemo.check(words_str):
        raise ValueError("Invalid mnemonic words or checksum")
    return mnemo.to_entropy(words_str)

# ── Public API ───────────────────────────────────────────────────

class VaporIdentity:
    """
    A strictly local Vapor/OCTO identity.
    """
    def __init__(self, seed: bytes):
        self.seed = seed
        self.private_key, self.public_key = seed_to_keypair(self.seed)
        self.onion = pubkey_to_onion(self.public_key)
        self.words = pubkey_to_words(self.public_key)

    @classmethod
    def generate(cls) -> "VaporIdentity":
        return cls(generate_seed())

    def mnemonic(self) -> str:
        return " ".join(self.words)

    def private_key_b64(self) -> str:
        return base64.b64encode(self.private_key).decode()

    def public_key_b64(self) -> str:
        return base64.b64encode(self.public_key).decode()


def identity_to_tor_keyfile(identity: VaporIdentity) -> bytes:
    """Export expanded private key in Tor ED25519-V3 format."""
    h = hashlib.sha512(identity.seed).digest()
    h_list = bytearray(h)
    h_list[0]  &= 248
    h_list[31] &= 127
    h_list[31] |= 64
    expanded = bytes(h_list)

    encoded = base64.b64encode(expanded).decode()
    return f"ED25519-V3:{encoded}".encode()
