import sys
import os
import socket
import logging

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("vapor-debug")

def check_imports():
    deps = [
        "aiohttp",
        "stem",
        "nacl",
        "mnemonic",
        "cryptography",
        "argon2"
    ]
    missing = []
    print("\n--- DEPENDENCY CHECK ---")
    for dep in deps:
        try:
            __import__(dep)
            print(f"[OK] {dep}")
        except ImportError as e:
            print(f"[!!] {dep} is MISSING")
            missing.append(dep)
    return missing

def check_port(port=8080):
    print("\n--- PORT CHECK ---")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            print(f"[OK] Port {port} is available")
        except socket.error:
            print(f"[!!] Port {port} is ALREADY IN USE")

def main():
    print("VAPOR SYSTEM DIAGNOSTICS")
    print("=========================")
    print(f"Python View: {sys.version}")
    print(f"Working Dir: {os.getcwd()}")
    
    missing = check_imports()
    check_port()
    
    print("\n--- SUMMARY ---")
    if not missing:
        print("All dependencies found! The daemon should be able to start.")
    else:
        print(f"Missing libraries: {', '.join(missing)}")
        print("Please run: pip install aiohttp stem pynacl mnemonic cryptography argon2-cffi")
    
    # Save to file for easy sharing
    with open("debug_report.txt", "w") as f:
        f.write(f"Python: {sys.version}\n")
        f.write(f"Missing: {', '.join(missing)}\n")
        f.write("Diagnostic complete.\n")
    print("\nReport saved to debug_report.txt")

if __name__ == "__main__":
    main()
