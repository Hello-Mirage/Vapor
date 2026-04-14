"""
VAPOR DAEMON 
─────────────────────────────────────────────────────────────────
Wraps the core components into an async Tor-backed messaging node.
Provides a local REST API that the .NET UI talks to.
─────────────────────────────────────────────────────────────────
"""
import asyncio
import base64
import json
import logging
from pathlib import Path
from aiohttp import web

from vault_crypto import SecureVault
from tor_manager import TorManager, VAPOR_MSG_ACK
from outbox import OutboxWorker, OutboxMessage, InboxMessage, SendMode, create_outbox_message
from crypto import derive_session, encrypt_message, decrypt_message, make_vapor_ack, verify_vapor_ack
from keygen import VaporIdentity, identity_to_tor_keyfile

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
log = logging.getLogger("vapord")

class VaporDaemon:
    def __init__(self, password: str, data_dir: Path, port: int = 8080):
        self.password = password
        self.data_dir = data_dir
        self.port = port
        
        self.vault = SecureVault(password, data_dir / "vault.db")
        self.tor = TorManager(data_dir / "tor", dev_mode=False) # Switch to True if running locally
        self.outbox = OutboxWorker(self.vault, self._deliver_envelope)
        self.app = web.Application()
        self.scanner_queue = []
        self.scanner_events = {}
        self._setup_routes()

    def _setup_routes(self):
        self.app.router.add_get('/api/status', self.api_status)
        self.app.router.add_post('/api/contact/add', self.api_add_contact)
        self.app.router.add_post('/api/message/send', self.api_send_message)
        self.app.router.add_get('/api/messages/{onion}', self.api_get_messages)
        self.app.router.add_get('/api/contacts', self.api_get_contacts)
        self.app.router.add_post('/api/shutdown', self.api_shutdown)
        self.app.router.add_get('/api/scanner/polls', self.api_scanner_polls)
        self.app.router.add_post('/api/scanner/accept', self.api_scanner_accept)
        self.app.router.add_post('/api/scanner/reject', self.api_scanner_reject)
        self.app.router.add_post('/api/identity/remake', self.api_identity_remake)
        
    async def start(self):
        # 1. Load or Generate Identity
        ident_data = self.vault.load_identity()
        if not ident_data:
            ident = VaporIdentity.generate()
            self.vault.save_identity(ident.words, ident.private_key, ident.public_key, ident.onion)
            self.vault.commit_to_disk()
        else:
            ident = VaporIdentity(ident_data["private_key"])
            
        self.identity = ident
        log.info(f"Identity loaded: {ident.onion}")
        
        # 2. Start Tor Hidden Service
        self.tor.set_message_callback(self._on_tor_message)
        self.tor.set_scanner_callback(self._on_scanner_hello)
        keyfile = identity_to_tor_keyfile(ident)
        await self.tor.start(keyfile, ident.onion)
        
        # 3. Start Outbox
        await self.outbox.start()
        
        # 4. Start internal REST API
        runner = web.AppRunner(self.app)
        await runner.setup()
        site = web.TCPSite(runner, '127.0.0.1', self.port)
        await site.start()
        log.info(f"Vapor Daemon API running on http://127.0.0.1:{self.port}")
        
    async def stop(self):
        self.vault.commit_to_disk()
        await self.outbox.stop(full_secure=True)
        await self.tor.stop()
        self.vault.close()

    # ── Internal Callbacks ──────────────────────────────────────────
    
    async def _deliver_envelope(self, onion: str, envelope_bytes: bytes) -> bool:
        # Wrapper around Tor delivery called by outbox worker
        import uuid
        msg_id = str(uuid.uuid4())
        return await self.tor.deliver(onion, msg_id, envelope_bytes)
        
    async def _on_tor_message(self, msg_id: str, envelope_bytes: bytes):
        try:
            # Decode envelope and verify
            from crypto import VaporEnvelope
            env = VaporEnvelope.from_bytes(envelope_bytes)
            contact_pub = env.sender_pub
            
            # Lookup contact
            contacts = self.vault.list_contacts()
            sender = next((c for c in contacts if c["their_pubkey"] == contact_pub), None)
            if not sender:
                log.warning("Received message from unknown sender, dropping.")
                return
                
            onion = sender["onion"]
            
            # Decrypt
            import pickle
            if sender["session_state"]:
                session = pickle.loads(sender["session_state"])
            else:
                session = derive_session(self.identity.private_key, contact_pub)
                
            plaintext, new_session = decrypt_message(env, session, contact_pub)
            
            # Save new session state
            self.vault.save_session(onion, pickle.dumps(new_session))
            
            # Store in inbox
            import time
            inbox_msg = InboxMessage(msg_id, onion, plaintext, int(time.time() * 1000))
            self.vault.store_received(inbox_msg)
            self.vault.commit_to_disk()
            log.info(f"Received and saved message from {onion[:10]}...")
            
        except Exception as e:
            log.error(f"Error handling tor message: {e}")

    def _on_scanner_hello(self, info: dict) -> bool:
        """Called when someone knocks via scanner. Blocks via threading event until UI accepts or 12s timeout."""
        try:
            onion = info['onion']
            pubkey = info['pubkey']
            
            existing = self.vault.get_contact(onion)
            if existing:
                return True
                
            import threading
            import uuid
            
            req_id = str(uuid.uuid4())
            safe_words = info.get('words', [])
            
            # Use mnemonic algorithm to provide their words as identity
            from keygen import pubkey_to_words
            computed_words = pubkey_to_words(pubkey)
            
            self.scanner_queue.append({
                "id": req_id,
                "onion": onion,
                "pubkey": pubkey,
                "words": computed_words,
                "ts": info.get('ts', 0)
            })
            
            evt = threading.Event()
            self.scanner_events[req_id] = {"event": evt, "accepted": False}
            
            evt.wait(timeout=12.0)
            
            accepted = self.scanner_events[req_id]["accepted"]
            
            del self.scanner_events[req_id]
            self.scanner_queue = [q for q in self.scanner_queue if q['id'] != req_id]
            
            return accepted
        except Exception as e:
            log.error(f"Scanner error: {e}")
            return False

    # ── REST API Hooks ──────────────────────────────────────────────
    
    async def api_status(self, request):
        return web.json_response({
            "status": "online",
            "onion": self.identity.onion,
            "words": self.identity.words
        })
        
    async def api_get_contacts(self, request):
        contacts = self.vault.list_contacts()
        for c in contacts:
            c['their_pubkey'] = base64.b64encode(c['their_pubkey']).decode()
            if c['session_state']:
                c['session_state'] = 'active'
        return web.json_response(contacts)
        
    async def api_get_messages(self, request):
        onion = request.match_info['onion']
        msgs = self.vault.get_conversation(onion)
        return web.json_response(msgs)

    async def api_scanner_polls(self, request):
        safe_queue = []
        for q in self.scanner_queue:
            q_copy = dict(q)
            q_copy['pubkey'] = base64.b64encode(q['pubkey']).decode()
            safe_queue.append(q_copy)
        return web.json_response(safe_queue)
        
    async def api_scanner_accept(self, request):
        data = await request.json()
        req_id = data.get('id')
        if req_id in self.scanner_events:
            req = next(q for q in self.scanner_queue if q['id'] == req_id)
            self.vault.add_contact(req['onion'], req['pubkey'], "New Contact")
            self.vault.commit_to_disk()
            self.scanner_events[req_id]["accepted"] = True
            self.scanner_events[req_id]["event"].set()
            return web.json_response({"success": True})
        return web.json_response({"error": "Expired or not found"}, status=400)
        
    async def api_scanner_reject(self, request):
        data = await request.json()
        req_id = data.get('id')
        if req_id in self.scanner_events:
            self.scanner_events[req_id]["accepted"] = False
            self.scanner_events[req_id]["event"].set()
        return web.json_response({"success": True})

    async def api_add_contact(self, request):
        data = await request.json()
        words = data.get('words', '').split()
        if len(words) != 24:
            return web.json_response({"error": "Invalid 24 words"}, status=400)
            
        try:
            from keygen import words_to_pubkey, pubkey_to_onion
            pubkey = words_to_pubkey(words)
            onion = pubkey_to_onion(pubkey)
            self.vault.add_contact(onion, pubkey)
            self.vault.commit_to_disk()
            # Try to knock on their scanner
            success = await self.tor.send_hello(
                onion,
                self.identity.onion,
                self.identity.public_key,
                self.identity.words
            )
            return web.json_response({"success": True, "onion": onion, "accepted": success})
        except Exception as e:
            return web.json_response({"error": str(e)}, status=500)

    async def api_send_message(self, request):
        data = await request.json()
        onion = data.get('onion')
        text = data.get('text')
        
        contact = self.vault.get_contact(onion)
        if not contact:
            return web.json_response({"error": "Unknown contact"}, status=404)
            
        try:
            import pickle
            if contact["session_state"]:
                session = pickle.loads(contact["session_state"])
            else:
                session = derive_session(self.identity.private_key, contact["their_pubkey"])
                
            envelope, new_session = encrypt_message(
                text, session, self.identity.private_key, self.identity.public_key
            )
            
            # Save updated session
            self.vault.save_session(onion, pickle.dumps(new_session))
            
            # Store in local history (inbox table with direction='sent')
            self.vault.store_sent(onion, text)
            
            # Queue to Outbox
            msg = create_outbox_message(onion, envelope.to_bytes(), SendMode.STANDARD)
            self.vault.enqueue(msg)
            self.vault.commit_to_disk()
            
            return web.json_response({"success": True, "msg_id": msg.msg_id})
        except Exception as e:
            return web.json_response({"error": str(e)}, status=500)

    async def api_shutdown(self, request):
        asyncio.create_task(self._shutdown_daemon())
        return web.json_response({"success": True})

    async def _shutdown_daemon(self):
        await asyncio.sleep(0.5)
        self.vault.commit_to_disk()
        import os, signal
        os.kill(os.getpid(), signal.SIGINT)


    async def api_identity_remake(self, request):
        """Discards current identity and generates a new one."""
        try:
            log.info("Regenerating identity...")
            new_ident = VaporIdentity.generate()
            self.identity = new_ident
            
            # Save and commit
            self.vault.save_identity(new_ident.words, new_ident.private_key, new_ident.public_key, new_ident.onion)
            self.vault.commit_to_disk()
            
            # Hot-swap Tor hidden service
            # We need to compute the keyfile string for Tor
            new_key_content = identity_to_tor_keyfile(new_ident)
            await self.tor.refresh_onion(new_key_content, new_ident.onion)
            
            return web.json_response({
                "success": True, 
                "onion": new_ident.onion, 
                "words": new_ident.words
            })
        except Exception as e:
            log.error(f"Remake identity failed: {e}")
            return web.json_response({"success": False, "error": str(e)}, status=500)

if __name__ == "__main__":
    import sys
    password = sys.argv[1] if len(sys.argv) > 1 else "default_password"
    data_dir = Path.home() / "Vapor_Secure_Vault"
    
    daemon = VaporDaemon(password, data_dir)
    loop = asyncio.get_event_loop()
    try:
        loop.run_until_complete(daemon.start())
        loop.run_forever()
    except KeyboardInterrupt:
        pass
    finally:
        loop.run_until_complete(daemon.stop())
