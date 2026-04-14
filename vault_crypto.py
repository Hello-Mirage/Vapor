"""
OCTO Vault Crypto — Layer 8 of 8
─────────────────────────────────────────────────────────────────
Encrypt SQLite at rest using AES-256-GCM envelope.
Zero plaintext data is written to disk. The database is entirely
loaded into an in-memory SQLite instance via conn.deserialize()
and then saved back via conn.serialize().
─────────────────────────────────────────────────────────────────
"""

import sqlite3
import os
import threading
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2.low_level import hash_secret_raw, Type

from outbox import Vault, DB_PATH

ARGON2_TIME = 3
ARGON2_MEMORY = 65536
ARGON2_THREADS = 2
ARGON2_HASHLEN = 32

class SecureVault(Vault):
    """
    Encrypts the entire SQLite DB file using AES-256-GCM.
    Operates normally over a :memory: database at runtime.
    """
    def __init__(self, password: str, db_path: Path = DB_PATH):
        self.encrypted_path = Path(str(db_path) + ".enc")
        self.encrypted_path.parent.mkdir(parents=True, exist_ok=True)
        self.password = password.encode("utf-8")
        self._lock = threading.Lock()
        
        db_bytes = self._load_and_decrypt()
        
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        
        if db_bytes:
            self._conn.deserialize(db_bytes)
            
        self._init_schema()

    def _derive_key(self, salt: bytes) -> bytes:
        return hash_secret_raw(
            secret=self.password,
            salt=salt,
            time_cost=ARGON2_TIME,
            memory_cost=ARGON2_MEMORY,
            parallelism=ARGON2_THREADS,
            hash_len=ARGON2_HASHLEN,
            type=Type.ID
        )

    def _load_and_decrypt(self) -> bytes | None:
        if not self.encrypted_path.exists():
            return None
            
        with open(self.encrypted_path, "rb") as f:
            data = f.read()
            
        if len(data) < 16 + 12: # salt + nonce
            raise ValueError("Encrypted vault file is corrupted or too short")
            
        salt = data[:16]
        nonce = data[16:28]
        ciphertext = data[28:]
        
        key = self._derive_key(salt)
        aesgcm = AESGCM(key)
        
        try:
            db_bytes = aesgcm.decrypt(nonce, ciphertext, None)
            return db_bytes
        except Exception:
            raise ValueError("Incorrect password or corrupted vault file")

    def commit_to_disk(self):
        """
        Serializes the in-memory DB and writes it to disk as an AES-GCM envelope.
        Must be called periodically or cleanly on shutdown to save changes.
        """
        with self._lock:
            db_bytes = self._conn.serialize()
            
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        key = self._derive_key(salt)
        
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, db_bytes, None)
        
        # Write securely (write to temp then rename)
        temp_path = self.encrypted_path.with_suffix(".tmp")
        with open(temp_path, "wb") as f:
            f.write(salt + nonce + ciphertext)
            
        os.replace(temp_path, self.encrypted_path)
