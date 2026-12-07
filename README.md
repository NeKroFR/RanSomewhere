# RanSomewhere
**RanSomewhere** is a minimalist Proof of Concept (PoC) ransomware designed for educational purposes to train reverse engineering and malware analysis.
It demonstrates basic ransomware behavior by encrypting files in the current user's profile.

**WARNING:** Use only in a secure, isolated lab (a Windows VM for example). Unauthorized use is prohibited, and the author is not responsible for misuse.

## Features

- Encrypts files under the current user's profile (`%USERPROFILE%`) using the **AES-256-CBC** encryption algorithm.
- Minimalist implementation focused on showcasing essential ransomware behavior.
- Designed as a learning tool to understand the mechanics of ransomware.

## How It Works

### Overall Architecture
The system consists of a client-side encryptor/decryptor and a server-side key generator and web app. The client communicates with the server to fetch RSA public keys for encryption, and users can retrieve private keys via a web interface for decryption.


### Encryption Process
The encryptor fetches a key from the server, generates an AES key, encrypts files, and stores necessary data for later decryption.

```mermaid
sequenceDiagram
    participant Client as RanSomewhere.exe
    participant Server as keygen.py (TCP)
    participant Files as User Files
    Client->>Server: Request RSA Public Key
    Server->>Client: Send Victim ID & RSA Public Modulus
    Client->>Client: Generate Random AES-256 Key
    Client->>Client: Encrypt AES Key with RSA-OAEP
    Client->>Client: Create RANSOM_NOTE.txt with ID & Server URL
    Client->>Client: Store Encrypted Key in %APPDATA%\key.enc
    Client->>Files: Enumerate & Encrypt Files (AES-CBC with HMAC)
    Client->>Client: Self-Delete
```

### Decryption Process
Using the decryptor verifies that the private key from the webserver and restores files.

```mermaid
sequenceDiagram
    participant User as User/Browser
    participant Server as server.py (HTTP)
    participant Decrypt as Decrypt.exe
    participant Files as User Files
    User->>Server: Enter Victim ID & Fake Transaction ID
    Server->>User: Return RSA Private Key (n-d-p-q-dp-dq-qinv)
    User->>Decrypt: Input Private Key
    Decrypt->>Decrypt: Import RSA Private Key
    Decrypt->>Decrypt: Decrypt & Verify %APPDATA%\verify.enc
    alt Valid Key
        Decrypt->>Decrypt: Decrypt %APPDATA%\key.enc to Get AES Key
        Decrypt->>Files: Decrypt Listed Files from .paths.txt (AES-CBC, Check HMAC)
        Decrypt->>Decrypt: Cleanup Auxiliary Files
    else Invalid
        Decrypt->>User: Error - Invalid Key
    end
```

## Prerequisites
- A secured environment to test the client (a **Windows 10/11 VM** for example; the client uses OAEP-SHA256)
- **Docker** installed on the host for running the server.
- **MinGW** (x86_64-w64-mingw32-gcc, or the `-posix` variant) on a Linux host for compiling the client


## Installation

Once you have all the prequisites, you can setup the environment with:
```
git clone https://github.com/NeKroFR/RanSomewhere.git
cd RanSomewhere
make                        # make the client
docker compose up --build   # or: docker-compose up --build
```

If your MinGW install only provides `x86_64-w64-mingw32-gcc-posix`, run `make CC=x86_64-w64-mingw32-gcc-posix`.

The server stores its key database in `./data/database.txt` so keys survive container rebuilds. The container runs as root, so resetting the lab may require `sudo rm -f data/database.txt`.

### Client Setup
Create a folder **outside the user profile** (for example `C:\Lab`) and copy `RanSomewhere.exe`, `Decrypt.exe` and `config.ini` into it. Do **not** place the folder under `Desktop`, `Downloads` or `Documents`: the client encrypts the current user's profile, and the decryptor must survive.

Add a Windows Defender exclusion for `C:\Lab` (or disable real-time protection in the isolated VM) before running the client.

Then edit `config.ini`:

- `external_ip` must be the **Docker host's LAN IP**, not `127.0.0.1`.
- `keygen_port` and `web_port` must match the published ports.

Start the server before the client. If the client prints `Failed to retrieve public key`, check `external_ip`, the ports, the host firewall, and that the server is running.

Disable OneDrive/known-folder redirection or use local folders for the test files; reparse points and OneDrive placeholders are skipped.

If port 5000 is already in use (macOS AirPlay is a common case), change `web_port` in `config.ini` **and** the `5000:5000` mapping in `docker-compose.yml`; do the same for 4050. Compose v2 may warn that `version` is obsolete; it is kept for older `docker-compose`.

Run `RanSomewhere.exe` from `C:\Lab`. After encryption, the ransom note is `RANSOM_NOTE.txt` on the Desktop and the web UI is at `http://<host>:5000`. The decryptor accepts the full private key returned by the page (click the key box to select it all).

Files that are locked by other processes or marked read-only are skipped; their originals are left untouched.

The client refuses to run again while `%APPDATA%\key.enc` exists. To reset, restore the VM snapshot. Deleting `key.enc`, `verify.enc` or `.paths.txt` does **not** decrypt files and makes them unrecoverable; deleting `.paths.done` only loses resume progress. Only clear them after restoring the snapshot. Deleting the host-side `data/database.txt` invalidates every previously issued ID, so do it only when resetting all VMs. Take a snapshot before each run.

The lab assumes an ASCII user profile and paths shorter than `MAX_PATH` (260 characters); the ANSI Win32 APIs skip non-ASCII or over-long paths.

The host firewall must allow inbound TCP 4050 and 5000. The page works offline; the Tailwind CDN only affects styling.

## Disclaimer

This malware is intended for educational purposes only. It should not be used in any real-world attacks or unauthorized environments. The author is not responsible for any misuse of this code.
