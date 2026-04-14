#  VAPOR 
### Secure, Peer-to-Peer, Tor-Powered Messenger

Vapor is a high-end, decentralized messaging platform designed for maximum privacy and anonymity. It operates entirely over the Tor network, meaning there are no central servers, no meta-data logging, and your IP address is never exposed.

##  Key Features
- **True P2P Architecture**: Direct node-to-node communication. No middleman.
- **Onion-Routing**: All traffic is routed through the Tor network via v3 Hidden Services.
- **Cyber-Stealth UI**: A premium, glassmorphic interface built with Avalonia UI.
- **Network RADAR**: Real-time scanning for incoming handshakes with manual "Accept/Reject" logic.
- **BIP-39 Identity**: Your identity is derived from a 24-word mnemonic phrase, reconstructible and persistent.
- **Layer 8 Encryption**: AES-256-GCM encrypted local vault. Zero plaintext data ever touches the disk.

##  Tech Stack
- **Frontend**: .NET 8.0, Avalonia UI
- **Backend Orchestrator**: Python 3.11+
- **Networking**: Tor (via `stem`), `aiohttp` (Internal API)
- **Cryptography**: `PyNaCl` (Ed25519/X25519), `cryptography` (AES-GCM), `mnemonic` (BIP-39)

## Installation

### Prerequisites
1. **Python 3.11+**: Ensure `python` is in your PATH.
2. **.NET 8 SDK**: For building the Avalonia frontend.
3. **Tor**: The standard Tor service should be running or available.

### Setup
1. Clone the repository:
   ```bash
   git clone https://github.com/your-repo/vapor.git
   cd vapor
   ```

2. Install Python dependencies:
   ```bash
   pip install aiohttp stem pynacl mnemonic cryptography argon2-cffi
   ```

3. Build the UI:
   ```bash
   cd ui
   dotnet build
   ```

##  Usage
To start the application, navigate to the `ui` directory and run:

```bash
dotnet run
```

The application will automatically initialize the secure Python daemon in the background and connect to the Tor network. 

> [!IMPORTANT]
> **Safety First**: Your 24-word mnemonic is the ONLY way to recover your identity. Store it offline! The app stores your encrypted vault in `~/Vapor_Secure_Vault/`.

##  Security Model
Vapor implements an "In-Memory" security model. The local database is decrypted into RAM on startup and immediately re-encrypted using AES-GCM before being committed to disk. This mitigates forensics risks if the device is seized while powered off.
