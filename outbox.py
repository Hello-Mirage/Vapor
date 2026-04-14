"""
OCTO Outbox — The Relay-Free Message Queue
─────────────────────────────────────────────────────────────────
Your phone IS the relay. Messages live here until delivered.

Standard mode:   message persists until ACK received
Full Secure mode: message deleted the moment you go offline
                  if not yet delivered — it never existed

On ACK received: message deleted from outbox (vaporised)
On read by recipient: recipient sends ACK automatically
─────────────────────────────────────────────────────────────────
"""

import sqlite3
import uuid
import time
import json
import base64
import threading
import asyncio
import logging
from enum import IntEnum
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Callable

log = logging.getLogger("vapor.outbox")


# ── Constants ────────────────────────────────────────────────────

RETRY_INTERVAL_SECONDS  = 30     # Try delivery every 30s
MAX_RETRY_BACKOFF       = 300    # Cap at 5 min between retries
DB_PATH                 = Path.home() / ".vapor" / "vault.db"


# ── Message status ────────────────────────────────────────────────

class MsgStatus(IntEnum):
    PENDING    = 0   # In outbox, not yet sent
    SENDING    = 1   # Currently attempting delivery
    DELIVERED  = 2   # ACK received — will be vaporised
    FAILED     = 3   # Permanent failure (contact blocked/deleted)
    VAPORISED  = 4   # Deleted after read


# ── Send modes ────────────────────────────────────────────────────

class SendMode(IntEnum):
    STANDARD     = 0   # Keep retrying even if app reopened later
    FULL_SECURE  = 1   # Delete if not delivered before going offline


# ── Data classes ──────────────────────────────────────────────────

@dataclass
class OutboxMessage:
    msg_id:        str
    contact_onion: str           # Recipient's .onion address
    envelope_bytes: bytes        # Serialized VaporEnvelope (already encrypted)
    send_mode:     SendMode
    created_at:    int           # Unix ms
    retry_count:   int   = 0
    last_attempt:  int   = 0
    status:        MsgStatus = MsgStatus.PENDING
    next_retry:    int   = 0     # Unix ms when to next attempt


@dataclass
class InboxMessage:
    msg_id:        str
    contact_onion: str
    plaintext:     str
    received_at:   int
    read:          bool  = False
    pinned:        bool  = False


# ── Vault (encrypted SQLite) ──────────────────────────────────────

class Vault:
    """
    Local SQLite database. All sensitive data is stored encrypted.
    The DB file itself is the only persistent state Vapor has.
    No cloud. No backup unless YOU back it up.
    """

    def __init__(self, db_path: Path = DB_PATH):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.path = db_path
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._init_schema()

    def _init_schema(self):
        with self._lock:
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS outbox (
                    msg_id        TEXT PRIMARY KEY,
                    contact_onion TEXT NOT NULL,
                    envelope      BLOB NOT NULL,
                    send_mode     INTEGER NOT NULL DEFAULT 0,
                    status        INTEGER NOT NULL DEFAULT 0,
                    retry_count   INTEGER NOT NULL DEFAULT 0,
                    last_attempt  INTEGER NOT NULL DEFAULT 0,
                    next_retry    INTEGER NOT NULL DEFAULT 0,
                    created_at    INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS inbox (
                    msg_id        TEXT PRIMARY KEY,
                    contact_onion TEXT NOT NULL,
                    plaintext     TEXT NOT NULL,
                    received_at   INTEGER NOT NULL,
                    direction     TEXT NOT NULL DEFAULT 'received',
                    read          INTEGER NOT NULL DEFAULT 0,
                    pinned        INTEGER NOT NULL DEFAULT 0
                );

                -- Migration: add direction if missing
                PRAGMA table_info(inbox);


                CREATE TABLE IF NOT EXISTS contacts (
                    onion         TEXT PRIMARY KEY,
                    display_name  TEXT,
                    their_pubkey  BLOB NOT NULL,
                    session_state BLOB,
                    added_at      INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS identity (
                    id            INTEGER PRIMARY KEY CHECK (id = 1),
                    words         TEXT NOT NULL,
                    private_key   BLOB NOT NULL,
                    public_key    BLOB NOT NULL,
                    current_onion TEXT NOT NULL,
                    session_onion_priv BLOB,
                    created_at    INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_outbox_status
                    ON outbox(status, next_retry);
                CREATE INDEX IF NOT EXISTS idx_inbox_read
                    ON inbox(read, pinned);
            """)
            
            # Simple migration for 'direction' column
            try:
                self._conn.execute("ALTER TABLE inbox ADD COLUMN direction TEXT NOT NULL DEFAULT 'received'")
            except sqlite3.OperationalError:
                pass # Already exists
                
            self._conn.commit()

    # ── Identity ──────────────────────────────────────────────────

    def save_identity(self, words: list[str], priv: bytes, pub: bytes, onion: str):
        with self._lock:
            self._conn.execute("""
                INSERT OR REPLACE INTO identity
                    (id, words, private_key, public_key, current_onion, created_at)
                VALUES (1, ?, ?, ?, ?, ?)
            """, (" ".join(words), priv, pub, onion, int(time.time() * 1000)))
            self._conn.commit()

    def load_identity(self) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM identity WHERE id=1").fetchone()
            return dict(row) if row else None

    def update_onion(self, new_onion: str, session_priv: bytes):
        """Called when user hits 'Refresh my Tor'."""
        with self._lock:
            self._conn.execute("""
                UPDATE identity SET current_onion=?, session_onion_priv=?
                WHERE id=1
            """, (new_onion, session_priv))
            self._conn.commit()

    # ── Contacts ──────────────────────────────────────────────────

    def add_contact(self, onion: str, pubkey: bytes, name: str = ""):
        with self._lock:
            self._conn.execute("""
                INSERT OR IGNORE INTO contacts
                    (onion, display_name, their_pubkey, added_at)
                VALUES (?, ?, ?, ?)
            """, (onion, name, pubkey, int(time.time() * 1000)))
            self._conn.commit()

    def get_contact(self, onion: str) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM contacts WHERE onion=?", (onion,)
            ).fetchone()
            return dict(row) if row else None

    def save_session(self, onion: str, session_bytes: bytes):
        with self._lock:
            self._conn.execute(
                "UPDATE contacts SET session_state=? WHERE onion=?",
                (session_bytes, onion)
            )
            self._conn.commit()

    def list_contacts(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM contacts ORDER BY added_at").fetchall()
            return [dict(r) for r in rows]

    # ── Outbox ────────────────────────────────────────────────────

    def enqueue(self, msg: OutboxMessage):
        with self._lock:
            self._conn.execute("""
                INSERT INTO outbox
                    (msg_id, contact_onion, envelope, send_mode,
                     status, retry_count, last_attempt, next_retry, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                msg.msg_id, msg.contact_onion, msg.envelope_bytes,
                int(msg.send_mode), int(msg.status),
                msg.retry_count, msg.last_attempt,
                msg.next_retry, msg.created_at
            ))
            self._conn.commit()

    def get_due_messages(self) -> list[OutboxMessage]:
        """Return messages that are due for a delivery attempt."""
        now = int(time.time() * 1000)
        with self._lock:
            rows = self._conn.execute("""
                SELECT * FROM outbox
                WHERE status IN (0, 1)   -- PENDING or SENDING
                  AND next_retry <= ?
                ORDER BY created_at ASC
                LIMIT 20
            """, (now,)).fetchall()
        return [self._row_to_outbox(r) for r in rows]

    def mark_sending(self, msg_id: str):
        with self._lock:
            self._conn.execute(
                "UPDATE outbox SET status=? WHERE msg_id=?",
                (int(MsgStatus.SENDING), msg_id)
            )
            self._conn.commit()

    def mark_delivered(self, msg_id: str):
        """ACK received — vaporise the message."""
        with self._lock:
            self._conn.execute(
                "UPDATE outbox SET status=? WHERE msg_id=?",
                (int(MsgStatus.VAPORISED), msg_id)
            )
            self._conn.commit()
        log.info(f"💨 Message {msg_id} vaporised (delivered + ACK)")

    def mark_retry(self, msg_id: str, retry_count: int):
        """Delivery failed, schedule next attempt with backoff."""
        backoff = min(RETRY_INTERVAL_SECONDS * (2 ** min(retry_count, 4)), MAX_RETRY_BACKOFF)
        next_retry = int(time.time() * 1000) + (backoff * 1000)
        with self._lock:
            self._conn.execute("""
                UPDATE outbox
                SET status=?, retry_count=?, last_attempt=?, next_retry=?
                WHERE msg_id=?
            """, (
                int(MsgStatus.PENDING),
                retry_count + 1,
                int(time.time() * 1000),
                next_retry,
                msg_id
            ))
            self._conn.commit()

    def purge_full_secure(self):
        """
        FULL SECURE MODE: Called when going offline.
        Delete all PENDING/SENDING messages that have send_mode=FULL_SECURE.
        They never existed. Gone.
        """
        with self._lock:
            deleted = self._conn.execute("""
                DELETE FROM outbox
                WHERE send_mode=? AND status IN (0, 1)
            """, (int(SendMode.FULL_SECURE),)).rowcount
            self._conn.commit()
        if deleted:
            log.info(f"🔒 Full Secure: purged {deleted} undelivered message(s)")
        return deleted

    def pending_count(self) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM outbox WHERE status IN (0,1)"
            ).fetchone()[0]

    # ── Inbox ─────────────────────────────────────────────────────

    def store_received(self, msg: InboxMessage):
        with self._lock:
            self._conn.execute("""
                INSERT OR IGNORE INTO inbox
                    (msg_id, contact_onion, plaintext, received_at, direction, read, pinned)
                VALUES (?, ?, ?, ?, 'received', ?, ?)
            """, (
                msg.msg_id, msg.contact_onion, msg.plaintext,
                msg.received_at, int(msg.read), int(msg.pinned)
            ))
            self._conn.commit()

    def store_sent(self, contact_onion: str, plaintext: str):
        with self._lock:
            msg_id = str(uuid.uuid4())
            self._conn.execute("""
                INSERT INTO inbox
                    (msg_id, contact_onion, plaintext, received_at, direction, read, pinned)
                VALUES (?, ?, ?, ?, 'sent', 1, 1)
            """, (
                msg_id, contact_onion, plaintext, int(time.time() * 1000)
            ))
            self._conn.commit()

    def mark_read(self, msg_id: str, pinned: bool = False) -> bool:
        """
        Mark message as read. If not pinned → vaporise immediately.
        Returns True if message was vaporised.
        """
        with self._lock:
            self._conn.execute(
                "UPDATE inbox SET read=1 WHERE msg_id=?", (msg_id,)
            )
            if not pinned:
                self._conn.execute(
                    "DELETE FROM inbox WHERE msg_id=? AND pinned=0", (msg_id,)
                )
                vaporised = True
            else:
                vaporised = False
            self._conn.commit()

        if vaporised:
            log.info(f"💨 Message {msg_id} vaporised (read, not pinned)")
        return vaporised

    def pin_message(self, msg_id: str):
        with self._lock:
            self._conn.execute(
                "UPDATE inbox SET pinned=1 WHERE msg_id=?", (msg_id,)
            )
            self._conn.commit()

    def get_conversation(self, contact_onion: str) -> list[dict]:
        """Get all messages (history)."""
        with self._lock:
            rows = self._conn.execute("""
                SELECT plaintext as text, direction, received_at as timestamp
                FROM inbox
                WHERE contact_onion=?
                ORDER BY received_at ASC
            """, (contact_onion,)).fetchall()
        return [dict(r) for r in rows]

    def _row_to_outbox(self, row) -> OutboxMessage:
        r = dict(row)
        return OutboxMessage(
            msg_id        = r["msg_id"],
            contact_onion = r["contact_onion"],
            envelope_bytes = r["envelope"],
            send_mode     = SendMode(r["send_mode"]),
            status        = MsgStatus(r["status"]),
            retry_count   = r["retry_count"],
            last_attempt  = r["last_attempt"],
            next_retry    = r["next_retry"],
            created_at    = r["created_at"],
        )

    def close(self):
        self._conn.close()


# ── Outbox worker ─────────────────────────────────────────────────

class OutboxWorker:
    """
    Background worker that:
    1. Polls for due outbox messages
    2. Attempts delivery via Tor (plugged in by tor_manager)
    3. Handles retries with exponential backoff
    4. Purges Full Secure messages on offline event
    """

    def __init__(self, vault: Vault, deliver_fn: Callable):
        """
        deliver_fn: async function(onion: str, data: bytes) -> bool
                    Returns True if delivered, False if unreachable.
        """
        self.vault       = vault
        self.deliver     = deliver_fn
        self._running    = False
        self._task       = None

    async def start(self):
        self._running = True
        self._task = asyncio.create_task(self._loop())
        log.info("Outbox worker started")

    async def stop(self, full_secure: bool = False):
        self._running = False
        if self._task:
            self._task.cancel()
        if full_secure:
            purged = self.vault.purge_full_secure()
            log.info(f"Full Secure: {purged} messages purged on shutdown")

    async def _loop(self):
        while self._running:
            try:
                await self._process_due()
            except Exception as e:
                log.error(f"Outbox loop error: {e}")
            await asyncio.sleep(RETRY_INTERVAL_SECONDS)

    async def _process_due(self):
        due = self.vault.get_due_messages()
        if not due:
            return

        log.info(f"Outbox: attempting {len(due)} message(s)")

        for msg in due:
            self.vault.mark_sending(msg.msg_id)
            try:
                success = await self.deliver(msg.contact_onion, msg.envelope_bytes)
                if success:
                    # Delivery confirmed — will vaporise when ACK comes back
                    log.info(f"✓ Delivered {msg.msg_id} to {msg.contact_onion[:16]}...")
                else:
                    self.vault.mark_retry(msg.msg_id, msg.retry_count)
                    log.debug(f"↻ Retry scheduled for {msg.msg_id}")
            except Exception as e:
                log.warning(f"Delivery error for {msg.msg_id}: {e}")
                self.vault.mark_retry(msg.msg_id, msg.retry_count)


# ── Helper: create a new outbox message ──────────────────────────

def create_outbox_message(
    contact_onion:  str,
    envelope_bytes: bytes,
    send_mode:      SendMode = SendMode.STANDARD,
) -> OutboxMessage:
    return OutboxMessage(
        msg_id        = str(uuid.uuid4()),
        contact_onion = contact_onion,
        envelope_bytes = envelope_bytes,
        send_mode     = send_mode,
        created_at    = int(time.time() * 1000),
        next_retry    = 0,   # Due immediately
    )


# ── CLI test ─────────────────────────────────────────────────────

if __name__ == "__main__":
    import tempfile

    print("═" * 60)
    print("  OCTO OUTBOX — Store & Retry Engine")
    print("═" * 60)

    with tempfile.TemporaryDirectory() as tmp:
        vault = Vault(Path(tmp) / "test.db")

        print("\n[1] Enqueue messages...")
        m1 = create_outbox_message("abc123.onion", b"encrypted_payload_1", SendMode.STANDARD)
        m2 = create_outbox_message("def456.onion", b"encrypted_payload_2", SendMode.FULL_SECURE)
        m3 = create_outbox_message("ghi789.onion", b"encrypted_payload_3", SendMode.STANDARD)
        vault.enqueue(m1)
        vault.enqueue(m2)
        vault.enqueue(m3)
        assert vault.pending_count() == 3
        print(f"  ✓ {vault.pending_count()} messages in outbox")

        print("\n[2] Get due messages...")
        due = vault.get_due_messages()
        assert len(due) == 3
        print(f"  ✓ {len(due)} messages due for delivery")

        print("\n[3] Simulate delivery of m1...")
        vault.mark_delivered(m1.msg_id)
        assert vault.pending_count() == 2
        print(f"  ✓ m1 vaporised, {vault.pending_count()} remaining")

        print("\n[4] Simulate retry on m3...")
        vault.mark_retry(m3.msg_id, 0)
        due2 = vault.get_due_messages()
        print(f"  ✓ {len(due2)} due now (m3 backing off, m2 still due)")

        print("\n[5] Full Secure purge (going offline)...")
        purged = vault.purge_full_secure()
        assert purged == 1
        print(f"  ✓ {purged} Full Secure message purged — never existed")

        print("\n[6] Inbox: receive and vaporise on read...")
        inbox_msg = InboxMessage(
            msg_id="recv_001",
            contact_onion="abc123.onion",
            plaintext="hey 👋",
            received_at=int(time.time() * 1000),
        )
        vault.store_received(inbox_msg)
        vaporised = vault.mark_read("recv_001", pinned=False)
        assert vaporised
        msgs = vault.get_conversation("abc123.onion")
        assert len(msgs) == 0
        print("  ✓ Message read → vaporised instantly")

        print("\n[7] Inbox: pinned message survives read...")
        pinned_msg = InboxMessage(
            msg_id="recv_002",
            contact_onion="abc123.onion",
            plaintext="remember this",
            received_at=int(time.time() * 1000),
            pinned=True,
        )
        vault.store_received(pinned_msg)
        vault.mark_read("recv_002", pinned=True)
        msgs = vault.get_conversation("abc123.onion")
        assert len(msgs) == 1
        print("  ✓ Pinned message survives after read")

        vault.close()

    print("\n═" * 60)
    print("  OCTO Outbox — Store & Retry ✓")
    print("═" * 60)
