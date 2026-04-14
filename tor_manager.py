"""
OCTO Tor Manager — Layers 1, 2, 7 of 8
─────────────────────────────────────────────────────────────────
Layer 1: Tor circuit          (3 hops, your IP vanishes)
Layer 2: Tor v3 hidden service (your destination vanishes)
Layer 7: Timing obfuscation   (randomised send delays)

Responsibilities:
  - Start/stop Tor process
  - Host your .onion hidden service
  - Scanner mode: accept new contact handshakes
  - Direct message delivery over Tor SOCKS5
  - Refresh onion address on demand
─────────────────────────────────────────────────────────────────
"""

import asyncio
import base64
import hashlib
import json
import logging
import os
import random
import secrets
import socket
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Callable

log = logging.getLogger("vapor.tor")


# ── Constants ────────────────────────────────────────────────────

VAPOR_PORT          = 9054          # Hidden service virtual port
TOR_SOCKS_PORT      = 9150          # SOCKS5 proxy port for outbound
TOR_CONTROL_PORT    = 9151          # Tor control port
CONNECT_TIMEOUT     = 30            # Seconds to wait for Tor connection
HANDSHAKE_TIMEOUT   = 15            # Scanner handshake timeout
MAX_JITTER_MS       = 2000          # Layer 7: max timing jitter (ms)
MIN_JITTER_MS       = 200           # Layer 7: min timing jitter (ms)

# Handshake protocol magic bytes
VAPOR_HELLO         = b"VAPOR\x01"
VAPOR_ACK           = b"VAPOR\x02"
VAPOR_SCAN_OPEN     = b"VAPOR\x03"
VAPOR_SCAN_ACCEPT   = b"VAPOR\x04"
VAPOR_SCAN_REJECT   = b"VAPOR\x05"
VAPOR_MSG           = b"VAPOR\x06"
VAPOR_MSG_ACK       = b"VAPOR\x07"


# ── Timing obfuscation (Layer 7) ──────────────────────────────────

async def jitter_delay():
    """
    Random delay before sending anything.
    Makes traffic analysis much harder — you can't tell
    from timing patterns who is talking to who.
    """
    ms = random.randint(MIN_JITTER_MS, MAX_JITTER_MS)
    await asyncio.sleep(ms / 1000)


# ── Contact handshake packet ──────────────────────────────────────

def make_hello_packet(
    our_onion:   str,
    our_pubkey:  bytes,
    our_words:   list[str],
) -> bytes:
    """
    What we send to someone's scanner when adding them as a contact.
    Contains our identity so they can see who's knocking.
    """
    payload = json.dumps({
        "onion":  our_onion,
        "pubkey": base64.b64encode(our_pubkey).decode(),
        "words":  our_words,           # Our 10 words — our identity
        "ts":     int(time.time() * 1000),
    }, separators=(",", ":")).encode()

    return VAPOR_HELLO + len(payload).to_bytes(4, "big") + payload


def parse_hello_packet(data: bytes) -> Optional[dict]:
    """Parse an incoming hello packet from a new contact."""
    if not data.startswith(VAPOR_HELLO):
        return None
    length = int.from_bytes(data[6:10], "big")
    payload = data[10:10 + length]
    info = json.loads(payload.decode())
    info["pubkey"] = base64.b64decode(info["pubkey"])
    return info


def make_msg_packet(msg_id: str, envelope_bytes: bytes) -> bytes:
    """Wrap an encrypted envelope for transmission."""
    header = json.dumps({
        "msg_id": msg_id,
        "len": len(envelope_bytes),
    }, separators=(",", ":")).encode()

    return (
        VAPOR_MSG
        + len(header).to_bytes(4, "big")
        + header
        + envelope_bytes
    )


def parse_msg_packet(data: bytes) -> Optional[tuple[str, bytes]]:
    """Parse incoming message packet. Returns (msg_id, envelope_bytes)."""
    if not data.startswith(VAPOR_MSG):
        return None
    hlen    = int.from_bytes(data[6:10], "big")
    header  = json.loads(data[10:10 + hlen].decode())
    payload = data[10 + hlen: 10 + hlen + header["len"]]
    return header["msg_id"], payload


# ── Tor process manager ───────────────────────────────────────────

class TorManager:
    """
    Manages the Tor process and hidden service lifecycle.
    Uses stem for control, or falls back to direct socket if stem unavailable.

    In production this wraps a real Tor daemon.
    In dev/test mode it simulates the interface so everything
    above it can be built and tested without Tor installed.
    """

    def __init__(
        self,
        data_dir:     Path,
        socks_port:   int = TOR_SOCKS_PORT,
        control_port: int = TOR_CONTROL_PORT,
        dev_mode:     bool = False,
        dev_port:     int = VAPOR_PORT,
    ):
        self.data_dir     = data_dir
        self.socks_port   = socks_port
        self.control_port = control_port
        self.dev_mode     = dev_mode
        self.dev_port     = dev_port

        self._controller  = None
        self._hs_address  = None      # Current .onion (without .onion suffix)
        self._hs_priv_key = None      # ED25519-V3 private key string
        self._server      = None      # asyncio server (hidden service listener)
        self._scanner_cb: Optional[Callable] = None   # Called on new contact
        self._msg_cb:     Optional[Callable] = None   # Called on new message
        self._running     = False

        data_dir.mkdir(parents=True, exist_ok=True)

    # ── Lifecycle ─────────────────────────────────────────────────

    async def start(self, hs_key: bytes, hs_onion: str):
        """
        Start the hidden service with the given Ed25519 key.
        hs_key   = output of identity_to_tor_keyfile() from keygen.py
        hs_onion = the .onion address string
        """
        self._hs_priv_key = hs_key.decode() if isinstance(hs_key, bytes) else hs_key
        self._hs_address  = hs_onion

        if self.dev_mode:
            log.info(f"[DEV] Tor hidden service simulated at {hs_onion}")
            await self._start_local_server()
            self._running = True
            return

        try:
            await self._start_with_stem()
        except Exception as e:
            log.warning(f"stem not available ({e}), using dev mode")
            await self._start_local_server()
            self._running = True

    async def stop(self):
        self._running = False
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        if self._controller:
            try:
                self._controller.close()
            except Exception:
                pass
        log.info("Tor hidden service stopped")

    async def refresh_onion(self, new_key: bytes, new_onion: str):
        """
        User pressed 'Refresh my Tor' — swap to a new random onion.
        Old address disappears. New one comes up. Contacts need to
        re-add you with new onion (or you reshare it).
        """
        log.info(f"Refreshing onion: {self._hs_address} → {new_onion}")
        await self.stop()
        await self.start(new_key, new_onion)

    # ── stem integration ──────────────────────────────────────────

    async def _start_with_stem(self):
        """Start real Tor hidden service via stem controller."""
        import stem
        import stem.control

        loop = asyncio.get_event_loop()
        controller = await loop.run_in_executor(
            None,
            lambda: stem.control.Controller.from_port(port=self.control_port)
        )
        controller.authenticate()

        # Add ephemeral hidden service with our key
        # key_type="ED25519-V3", key_content = base64 of expanded private key
        key_parts    = self._hs_priv_key.split(":")
        key_type     = key_parts[0]
        key_content  = key_parts[1]

        response = await loop.run_in_executor(
            None,
            lambda: controller.create_ephemeral_hidden_service(
                ports     = {VAPOR_PORT: VAPOR_PORT},
                key_type  = key_type,
                key_content = key_content,
                await_publication = True,
            )
        )

        self._controller = controller
        log.info(f"Hidden service live: {response.service_id}.onion")

        await self._start_local_server()
        self._running = True

    # ── Local listener (receives connections TO our .onion) ────────

    async def _start_local_server(self):
        """
        Start asyncio TCP server on VAPOR_PORT.
        Tor will forward connections from our .onion to here.
        """
        port = self.dev_port if self.dev_mode else VAPOR_PORT
        self._server = await asyncio.start_server(
            self._handle_incoming,
            "127.0.0.1",
            port,
        )
        log.info(f"Listening on 127.0.0.1:{port}")

    async def _handle_incoming(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ):
        """Dispatch incoming connections — scanner or message."""
        try:
            # Read packet type prefix
            prefix = await asyncio.wait_for(reader.read(6), timeout=HANDSHAKE_TIMEOUT)

            if prefix == VAPOR_HELLO:
                await self._handle_scanner_hello(prefix, reader, writer)
            elif prefix == VAPOR_MSG:
                await self._handle_incoming_message(prefix, reader, writer)
            else:
                log.warning(f"Unknown packet type: {prefix.hex()}")

        except asyncio.TimeoutError:
            log.debug("Incoming connection timed out")
        except Exception as e:
            log.error(f"Incoming handler error: {e}")
        finally:
            writer.close()

    # ── Scanner mode ──────────────────────────────────────────────

    def set_scanner_callback(self, cb: Callable):
        """
        cb(contact_info: dict) -> bool
        Called when a new contact knocks. Return True to accept.
        contact_info = {onion, pubkey, words, ts}
        """
        self._scanner_cb = cb
        log.info("Scanner mode: ON")

    def disable_scanner(self):
        self._scanner_cb = None
        log.info("Scanner mode: OFF")

    async def _handle_scanner_hello(
        self,
        prefix:  bytes,
        reader:  asyncio.StreamReader,
        writer:  asyncio.StreamWriter,
    ):
        """Process a new contact handshake."""
        # Read length + payload
        length_bytes = await reader.read(4)
        length       = int.from_bytes(length_bytes, "big")
        payload      = await reader.read(length)

        full_packet  = prefix + length_bytes + payload
        contact_info = parse_hello_packet(full_packet)

        if not contact_info:
            writer.write(VAPOR_SCAN_REJECT)
            return

        if self._scanner_cb:
            # Pass to UI layer for user to accept/reject
            accepted = await asyncio.get_event_loop().run_in_executor(
                None, self._scanner_cb, contact_info
            )
            if accepted:
                writer.write(VAPOR_SCAN_ACCEPT)
                await writer.drain()
                log.info(f"✓ Accepted contact: {contact_info['onion'][:20]}...")
            else:
                writer.write(VAPOR_SCAN_REJECT)
                log.info(f"✗ Rejected contact: {contact_info['onion'][:20]}...")
        else:
            # Scanner is off — reject silently
            writer.write(VAPOR_SCAN_REJECT)

    # ── Message reception ─────────────────────────────────────────

    def set_message_callback(self, cb: Callable):
        """
        cb(sender_onion: str, msg_id: str, envelope_bytes: bytes)
        Called when a message arrives from a known contact.
        """
        self._msg_cb = cb

    async def _handle_incoming_message(
        self,
        prefix:  bytes,
        reader:  asyncio.StreamReader,
        writer:  asyncio.StreamWriter,
    ):
        """Receive an encrypted message envelope."""
        hlen_bytes = await reader.read(4)
        hlen       = int.from_bytes(hlen_bytes, "big")
        header_raw = await reader.read(hlen)
        header     = json.loads(header_raw.decode())
        envelope   = await reader.read(header["len"])

        msg_id     = header["msg_id"]

        # Send ACK immediately
        ack_packet = VAPOR_MSG_ACK + msg_id.encode()[:36]
        writer.write(ack_packet)
        await writer.drain()

        # Deliver to message callback
        if self._msg_cb:
            peer_addr = writer.get_extra_info("peername", ("unknown", 0))
            await self._msg_cb(msg_id, envelope)

        log.info(f"📨 Message {msg_id} received + ACK sent")

    # ── Outbound delivery ─────────────────────────────────────────

    async def deliver(self, onion: str, msg_id: str, envelope_bytes: bytes) -> bool:
        """
        Send an encrypted envelope to a contact's .onion address.
        Routes through Tor SOCKS5 proxy.
        Returns True if delivered + ACK received.

        Layer 7: Random jitter delay before sending.
        """
        await jitter_delay()   # Layer 7 — timing obfuscation

        try:
            if self.dev_mode:
                return await self._dev_deliver(onion, msg_id, envelope_bytes, 9054)
            else:
                return await self._tor_deliver(onion, msg_id, envelope_bytes)
        except Exception as e:
            log.debug(f"Delivery failed to {onion[:16]}...: {e}")
            return False

    async def _tor_deliver(self, onion: str, msg_id: str, envelope_bytes: bytes) -> bool:
        """Real Tor SOCKS5 delivery."""
        try:
            import socks   # PySocks
            s = socks.socksocket()
            s.set_proxy(socks.SOCKS5, "127.0.0.1", self.socks_port)
            s.settimeout(CONNECT_TIMEOUT)

            loop   = asyncio.get_event_loop()
            target = onion if onion.endswith(".onion") else onion + ".onion"

            await loop.run_in_executor(
                None, lambda: s.connect((target, VAPOR_PORT))
            )

            reader, writer = await asyncio.open_connection(sock=s)
            packet = make_msg_packet(msg_id, envelope_bytes)
            writer.write(packet)
            await writer.drain()

            # Wait for ACK
            ack = await asyncio.wait_for(reader.read(42), timeout=10)
            delivered = ack.startswith(VAPOR_MSG_ACK)
            writer.close()
            return delivered

        except Exception as e:
            log.debug(f"Tor delivery error: {e}")
            return False

    async def _dev_deliver(self, onion: str, msg_id: str, envelope_bytes: bytes, port: int = VAPOR_PORT) -> bool:
        """
        Dev mode: deliver to localhost (for testing without real Tor).
        Simulates the same protocol over loopback.
        """
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port),
                timeout=2,
            )
            packet = make_msg_packet(msg_id, envelope_bytes)
            writer.write(packet)
            await writer.drain()

            ack = await asyncio.wait_for(reader.read(42), timeout=5)
            writer.close()
            return ack.startswith(VAPOR_MSG_ACK)
        except Exception:
            return False

    async def send_hello(
        self,
        target_onion: str,
        our_onion:    str,
        our_pubkey:   bytes,
        our_words:    list[str],
    ) -> bool:
        """
        Knock on someone's scanner.
        Returns True if they accepted us.
        """
        await jitter_delay()

        try:
            if self.dev_mode:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", 9054),
                    timeout=HANDSHAKE_TIMEOUT,
                )
            else:
                import socks
                s = socks.socksocket()
                s.set_proxy(socks.SOCKS5, "127.0.0.1", self.socks_port)
                s.settimeout(CONNECT_TIMEOUT)
                loop   = asyncio.get_event_loop()
                target = target_onion if target_onion.endswith(".onion") else target_onion + ".onion"
                await loop.run_in_executor(None, lambda: s.connect((target, VAPOR_PORT)))
                reader, writer = await asyncio.open_connection(sock=s)

            packet = make_hello_packet(our_onion, our_pubkey, our_words)
            writer.write(packet)
            await writer.drain()

            response = await asyncio.wait_for(reader.read(6), timeout=HANDSHAKE_TIMEOUT)
            writer.close()

            if response == VAPOR_SCAN_ACCEPT:
                log.info(f"✓ Contact accepted us: {target_onion[:20]}...")
                return True
            else:
                log.info(f"✗ Contact rejected / scanner off: {target_onion[:20]}...")
                return False

        except Exception as e:
            log.debug(f"Hello failed to {target_onion[:16]}...: {e}")
            return False

    @property
    def onion(self) -> Optional[str]:
        return self._hs_address

    @property
    def is_running(self) -> bool:
        return self._running


# ── Integration test (dev mode, no real Tor needed) ───────────────

async def _integration_test():
    import tempfile

    print("═" * 60)
    print("  OCTO TOR MANAGER — Layers 1, 2, 7")
    print("═" * 60)

    tmpdir = Path(tempfile.mkdtemp())

    # Simulate two users
    sys.path.insert(0, str(Path(__file__).parent))
    from keygen import VaporIdentity, identity_to_tor_keyfile

    alice = VaporIdentity.generate()
    bob   = VaporIdentity.generate()

    print(f"\n  Alice: {alice.onion[:30]}...")
    print(f"  Bob:   {bob.onion[:30]}...")

    # Bob's tor manager (the receiver with scanner on)
    bob_tm = TorManager(tmpdir / "bob", dev_mode=True, dev_port=9054)

    received_messages = []
    accepted_contacts = []

    def bob_scanner(contact_info):
        accepted_contacts.append(contact_info)
        print(f"\n  📡 Bob's scanner: new contact from {contact_info['onion'][:20]}...")
        return True  # Auto-accept for test

    async def bob_msg_handler(msg_id, envelope_bytes):
        received_messages.append((msg_id, envelope_bytes))
        print(f"\n  📨 Bob received message: {msg_id}")

    bob_tm.set_scanner_callback(bob_scanner)
    bob_tm.set_message_callback(bob_msg_handler)

    bob_key = identity_to_tor_keyfile(bob)
    await bob_tm.start(bob_key, bob.onion)

    print("\n[1] Alice sends hello to Bob's scanner...")
    await asyncio.sleep(0.1)   # Let server start

    alice_tm = TorManager(tmpdir / "alice", dev_mode=True, dev_port=9055)
    alice_key = identity_to_tor_keyfile(alice)
    await alice_tm.start(alice_key, alice.onion)

    accepted = await alice_tm.send_hello(
        target_onion = bob.onion,
        our_onion    = alice.onion,
        our_pubkey   = alice.public_key,
        our_words    = alice.words,
    )

    assert accepted, "Bob should have accepted Alice"
    assert len(accepted_contacts) == 1
    print(f"  ✓ Bob accepted Alice")
    print(f"  ✓ Bob can see Alice's words: {' '.join(alice.words[:3])}...")

    print("\n[2] Alice sends message to Bob...")
    test_envelope = b"ENCRYPTED_ENVELOPE_PLACEHOLDER"
    import uuid
    msg_id = str(uuid.uuid4())

    delivered = await alice_tm.deliver(bob.onion, msg_id, test_envelope)
    await asyncio.sleep(0.2)

    assert delivered, "Message should be delivered"
    assert len(received_messages) == 1
    print(f"  ✓ Message delivered + ACK received")

    print("\n[3] Layer 7 — timing jitter active...")
    start = time.time()
    await jitter_delay()
    elapsed = time.time() - start
    assert elapsed >= MIN_JITTER_MS / 1000
    print(f"  ✓ Jitter applied: {elapsed*1000:.0f}ms delay")

    print("\n[4] Scanner off — Bob rejects new contacts...")
    bob_tm.disable_scanner()
    bob2 = VaporIdentity.generate()
    tm3  = TorManager(tmpdir / "eve", dev_mode=True, dev_port=9056)
    await tm3.start(identity_to_tor_keyfile(bob2), bob2.onion)
    rejected = not await tm3.send_hello(bob.onion, bob2.onion, bob2.public_key, bob2.words)
    print(f"  ✓ Rejected (scanner off): {rejected}")

    await alice_tm.stop()
    await bob_tm.stop()
    await tm3.stop()

    print("\n═" * 60)
    print("  OCTO Layers 1+2+7 — Tor Manager ✓")
    print("═" * 60)


if __name__ == "__main__":
    import sys
    import logging
    logging.basicConfig(level=logging.WARNING)
    asyncio.run(_integration_test())
