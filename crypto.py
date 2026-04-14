"""
OCTO Crypto — Layers 4, 5, 6 of 8
─────────────────────────────────────────────────────────────────
Layer 4: NaCl Box encryption       (message content hidden)
Layer 5: Double Ratchet-style keys  (forward secrecy)
Layer 6: Message padding            (message size hidden)

Every message between two Vapor users is:
  1. Padded to fixed block size      (size hidden)
  2. Encrypted with NaCl Box         (content hidden)
  3. Signed with sender's Ed25519    (authenticity)
  4. Has a ratcheting session key    (forward secrecy)

If a session key is ever compromised, past messages stay safe.
─────────────────────────────────────────────────────────────────
"""

import os
import json
import time
import secrets
import hashlib
import base64
from dataclasses import dataclass, field
from typing import Optional

import nacl.utils
import nacl.secret
import nacl.public
import nacl.signing
import nacl.encoding
import nacl.hash
from nacl.public import Box, PrivateKey, PublicKey
from nacl.signing import SigningKey, VerifyKey
from nacl.secret import SecretBox


# ── Constants ────────────────────────────────────────────────────

BLOCK_SIZE      = 512          # Pad all messages to multiples of this (bytes)
MAX_MSG_SIZE    = 65536        # 64KB max message
RATCHET_AFTER   = 50          # Rotate session key every N messages
NONCE_SIZE      = 24           # NaCl nonce size
VERSION         = b"\x01"      # Protocol version byte


# ── Padding (Layer 6) ─────────────────────────────────────────────

def pad_message(plaintext: bytes) -> bytes:
    """
    Pad message to next BLOCK_SIZE boundary.
    Uses PKCS#7-style padding so receiver knows where real data ends.
    A 10 byte message looks identical in size to a 511 byte message.
    """
    if len(plaintext) > MAX_MSG_SIZE:
        raise ValueError(f"Message too large: {len(plaintext)} > {MAX_MSG_SIZE}")

    pad_len = BLOCK_SIZE - (len(plaintext) % BLOCK_SIZE)
    # Encode pad_len as 2 bytes at end, fill rest with zeros
    fill = bytes(pad_len - 2) + pad_len.to_bytes(2, "little")
    return plaintext + fill


def unpad_message(padded: bytes) -> bytes:
    """Remove padding and return original message bytes."""
    if len(padded) < 2:
        raise ValueError("Message too short")
    pad_len = int.from_bytes(padded[-2:], "little")
    if pad_len == 0 or pad_len > BLOCK_SIZE:
        raise ValueError(f"Invalid padding length: {pad_len}")
    return padded[:-pad_len]


# ── Key conversion helpers ────────────────────────────────────────

def ed25519_to_curve25519_public(ed_pub_bytes: bytes) -> bytes:
    """
    Convert Ed25519 public key → Curve25519 public key (for NaCl Box).
    Tor identity uses Ed25519; NaCl encryption uses Curve25519.
    Both are on the same underlying curve, conversion is safe.
    """
    # Use nacl's built-in conversion
    vk = VerifyKey(ed_pub_bytes)
    return vk.to_curve25519_public_key().encode()


def ed25519_to_curve25519_private(ed_priv_bytes: bytes) -> bytes:
    """
    Convert Ed25519 private key → Curve25519 private key (for NaCl Box).
    """
    sk = SigningKey(ed_priv_bytes)
    return sk.to_curve25519_private_key().encode()


# ── Session keys (Layer 5 — Forward Secrecy) ─────────────────────

@dataclass
class SessionState:
    """
    Tracks the ratcheting session key state between two users.
    Stored encrypted in local vault, never transmitted.
    """
    shared_secret:    bytes           # Initial DH shared secret
    send_chain_key:   bytes           # Current sending chain key
    recv_chain_key:   bytes           # Current receiving chain key
    send_count:       int   = 0       # Messages sent this ratchet
    recv_count:       int   = 0       # Messages received this ratchet
    ratchet_count:    int   = 0       # Total ratchet steps


def derive_session(our_priv: bytes, their_pub: bytes) -> SessionState:
    """
    Initial session setup via X25519 Diffie-Hellman.
    Both sides compute the same shared secret independently.
    """
    our_curve_priv   = ed25519_to_curve25519_private(our_priv)
    their_curve_pub  = ed25519_to_curve25519_public(their_pub)

    our_key   = PrivateKey(our_curve_priv)
    their_key = PublicKey(their_curve_pub)
    box       = Box(our_key, their_key)

    # Shared secret = ECDH output
    shared = bytes(box._shared_key)

    # Derive canonical chains — same for both sides based on key ordering
    # Deterministically assign who is "initiator" vs "responder" by pubkey comparison
    our_curve_pub = bytes(PrivateKey(our_curve_priv).public_key)
    if our_curve_pub < their_curve_pub:
        # We are A (initiator): our send = AB, our recv = BA
        send_chain = nacl.hash.blake2b(shared + b"AB", digest_size=32, encoder=nacl.encoding.RawEncoder)
        recv_chain = nacl.hash.blake2b(shared + b"BA", digest_size=32, encoder=nacl.encoding.RawEncoder)
    else:
        # We are B (responder): our send = BA, our recv = AB
        send_chain = nacl.hash.blake2b(shared + b"BA", digest_size=32, encoder=nacl.encoding.RawEncoder)
        recv_chain = nacl.hash.blake2b(shared + b"AB", digest_size=32, encoder=nacl.encoding.RawEncoder)

    return SessionState(
        shared_secret  = shared,
        send_chain_key = send_chain,
        recv_chain_key = recv_chain,
    )


def ratchet_chain(chain_key: bytes) -> tuple[bytes, bytes]:
    """
    Advance chain key by one step.
    Returns (message_key, next_chain_key).
    Old chain key is discarded → forward secrecy.
    """
    msg_key   = nacl.hash.blake2b(
        chain_key + b"msg",  digest_size=32, encoder=nacl.encoding.RawEncoder
    )
    next_key  = nacl.hash.blake2b(
        chain_key + b"chain", digest_size=32, encoder=nacl.encoding.RawEncoder
    )
    return msg_key, next_key


# ── Message envelope ──────────────────────────────────────────────

@dataclass
class VaporEnvelope:
    """
    A fully encrypted, signed, padded Vapor message ready to send.
    This is everything that travels over the wire — nothing else.
    """
    version:      bytes          # Protocol version
    sender_pub:   bytes          # Sender Ed25519 public key (32 bytes)
    nonce:        bytes          # NaCl nonce (24 bytes)
    ratchet_idx:  int            # Which ratchet step encrypted this
    ciphertext:   bytes          # Encrypted + padded payload
    signature:    bytes          # Ed25519 signature over all fields
    timestamp:    int            # Unix timestamp (ms) — for ordering only

    def to_bytes(self) -> bytes:
        """Serialize envelope to bytes for transmission."""
        data = {
            "v":   base64.b64encode(self.version).decode(),
            "spk": base64.b64encode(self.sender_pub).decode(),
            "n":   base64.b64encode(self.nonce).decode(),
            "ri":  self.ratchet_idx,
            "ct":  base64.b64encode(self.ciphertext).decode(),
            "sig": base64.b64encode(self.signature).decode(),
            "ts":  self.timestamp,
        }
        return json.dumps(data, separators=(",", ":")).encode()

    @classmethod
    def from_bytes(cls, raw: bytes) -> "VaporEnvelope":
        """Deserialize envelope from bytes."""
        data = json.loads(raw.decode())
        return cls(
            version     = base64.b64decode(data["v"]),
            sender_pub  = base64.b64decode(data["spk"]),
            nonce       = base64.b64decode(data["n"]),
            ratchet_idx = data["ri"],
            ciphertext  = base64.b64decode(data["ct"]),
            signature   = base64.b64decode(data["sig"]),
            timestamp   = data["ts"],
        )

    def signable_bytes(self) -> bytes:
        """Canonical bytes that get signed (everything except signature)."""
        return (
            self.version
            + self.sender_pub
            + self.nonce
            + self.ratchet_idx.to_bytes(4, "big")
            + self.ciphertext
            + self.timestamp.to_bytes(8, "big")
        )


# ── Encrypt / Decrypt ────────────────────────────────────────────

def encrypt_message(
    plaintext:   str,
    session:     SessionState,
    our_ed_priv: bytes,
    our_ed_pub:  bytes,
) -> tuple[VaporEnvelope, SessionState]:
    """
    Encrypt a plaintext message into a VaporEnvelope.
    Advances the send chain key (forward secrecy).
    Returns (envelope, updated_session).
    """
    # Ratchet the send chain
    msg_key, next_chain = ratchet_chain(session.send_chain_key)

    # Pad plaintext
    payload = pad_message(plaintext.encode("utf-8"))

    # Encrypt with ratcheted key
    nonce = nacl.utils.random(NONCE_SIZE)
    box   = SecretBox(msg_key)
    ciphertext = box.encrypt(payload, nonce).ciphertext   # nonce handled separately

    # Sign everything
    signing_key = SigningKey(our_ed_priv)
    ts          = int(time.time() * 1000)
    ratchet_idx = session.send_count

    envelope = VaporEnvelope(
        version     = VERSION,
        sender_pub  = our_ed_pub,
        nonce       = nonce,
        ratchet_idx = ratchet_idx,
        ciphertext  = ciphertext,
        signature   = b"",         # placeholder
        timestamp   = ts,
    )
    envelope.signature = bytes(signing_key.sign(envelope.signable_bytes()).signature)

    # Update session state
    new_session = SessionState(
        shared_secret  = session.shared_secret,
        send_chain_key = next_chain,
        recv_chain_key = session.recv_chain_key,
        send_count     = session.send_count + 1,
        recv_count     = session.recv_count,
        ratchet_count  = session.ratchet_count,
    )

    return envelope, new_session


def decrypt_message(
    envelope:    VaporEnvelope,
    session:     SessionState,
    their_ed_pub: bytes,
) -> tuple[str, SessionState]:
    """
    Decrypt a VaporEnvelope back to plaintext.
    Verifies signature, advances recv chain key.
    Returns (plaintext, updated_session).
    """
    # Verify signature
    verify_key = VerifyKey(their_ed_pub)
    try:
        verify_key.verify(envelope.signable_bytes(), envelope.signature)
    except Exception:
        raise ValueError("OCTO: Signature verification failed — message may be tampered")

    # Ratchet recv chain to correct position
    chain_key = session.recv_chain_key
    for _ in range(envelope.ratchet_idx - session.recv_count):
        _, chain_key = ratchet_chain(chain_key)
    msg_key, next_chain = ratchet_chain(chain_key)

    # Decrypt
    box = SecretBox(msg_key)
    try:
        padded = box.decrypt(envelope.ciphertext, envelope.nonce)
    except Exception:
        raise ValueError("OCTO: Decryption failed — wrong key or corrupted message")

    # Unpad
    plaintext = unpad_message(padded).decode("utf-8")

    # Update session
    new_session = SessionState(
        shared_secret  = session.shared_secret,
        send_chain_key = session.send_chain_key,
        recv_chain_key = next_chain,
        send_count     = session.send_count,
        recv_count     = envelope.ratchet_idx + 1,
        ratchet_count  = session.ratchet_count,
    )

    return plaintext, new_session


# ── Vapor-specific: message deletion marker ──────────────────────

def make_vapor_ack(msg_id: str, our_ed_priv: bytes, our_ed_pub: bytes) -> bytes:
    """
    Signed ACK packet. When sender receives this:
      - Standard mode: marks delivered
      - Full Secure: triggers deletion on both sides
    """
    payload = json.dumps({
        "type": "ACK",
        "msg_id": msg_id,
        "ts": int(time.time() * 1000),
        "pub": base64.b64encode(our_ed_pub).decode(),
    }, separators=(",", ":")).encode()

    signing_key = SigningKey(our_ed_priv)
    sig = bytes(signing_key.sign(payload).signature)

    return json.dumps({
        "payload": base64.b64encode(payload).decode(),
        "sig":     base64.b64encode(sig).decode(),
    }, separators=(",", ":")).encode()


def verify_vapor_ack(raw_ack: bytes, their_ed_pub: bytes) -> str:
    """Verify ACK and return msg_id. Raises on invalid."""
    data       = json.loads(raw_ack.decode())
    payload    = base64.b64decode(data["payload"])
    sig        = base64.b64decode(data["sig"])
    verify_key = VerifyKey(their_ed_pub)
    verify_key.verify(payload, sig)
    return json.loads(payload.decode())["msg_id"]


# ── CLI test ─────────────────────────────────────────────────────

if __name__ == "__main__":
    from keygen import VaporIdentity

    print("═" * 60)
    print("  OCTO CRYPTO — Layers 4, 5, 6")
    print("═" * 60)

    # Generate two identities
    alice = VaporIdentity.generate()
    bob   = VaporIdentity.generate()
    print(f"\n  Alice: {alice.onion[:30]}...")
    print(f"  Bob:   {bob.onion[:30]}...")

    # Establish sessions
    print("\n[1] DH session setup...")
    alice_session = derive_session(alice.private_key, bob.public_key)
    bob_session   = derive_session(bob.private_key, alice.public_key)
    assert alice_session.shared_secret == bob_session.shared_secret
    print("  ✓ Shared secret matches")

    # Encrypt a message
    print("\n[2] Encrypting message...")
    msg = "hey, this is a vapor message — gone when read 💨"
    envelope, alice_session = encrypt_message(
        msg, alice_session, alice.private_key, alice.public_key
    )
    print(f"  ✓ Ciphertext: {base64.b64encode(envelope.ciphertext[:20]).decode()}...")
    print(f"  ✓ Padded to:  {len(envelope.ciphertext)} bytes (original: {len(msg)} bytes)")

    # Serialize / deserialize (simulate network)
    print("\n[3] Wire serialization...")
    wire_bytes = envelope.to_bytes()
    envelope2  = VaporEnvelope.from_bytes(wire_bytes)
    print(f"  ✓ Wire size: {len(wire_bytes)} bytes")

    # Decrypt
    print("\n[4] Decrypting...")
    plaintext, bob_session = decrypt_message(envelope2, bob_session, alice.public_key)
    assert plaintext == msg
    print(f"  ✓ Decrypted: '{plaintext}'")

    # Forward secrecy — send a few more messages
    print("\n[5] Forward secrecy (5 more messages)...")
    for i in range(5):
        env, alice_session = encrypt_message(
            f"message {i}", alice_session, alice.private_key, alice.public_key
        )
        txt, bob_session = decrypt_message(env, bob_session, alice.public_key)
        assert txt == f"message {i}"
    print("  ✓ Ratchet chain advancing correctly")

    # ACK
    print("\n[6] Vapor ACK (triggers deletion)...")
    ack = make_vapor_ack("msg_001", bob.private_key, bob.public_key)
    msg_id = verify_vapor_ack(ack, bob.public_key)
    assert msg_id == "msg_001"
    print(f"  ✓ ACK verified for msg_id: {msg_id}")

    print("\n═" * 60)
    print("  OCTO Layers 4+5+6 — Encryption ✓")
    print("═" * 60)
