<div align="center">
  <img src="img/icon.png" alt="YAS-Web" width="128" />
  <h1>YAS-Web</h1>
  <b><p>Zero-knowledge key storage &amp; post-quantum encryption platform.</p></b>
  <p>
    <a href="https://github.com/k-atusa/Yas-Web/releases"><img src="https://img.shields.io/github/v/release/k-atusa/Yas-Web?style=for-the-badge&color=30b065" alt="Release"></a> 
    <a href="https://github.com/k-atusa/Yas-Web/blob/main/LICENSE"><img src="https://img.shields.io/github/license/k-atusa/Yas-Web?style=for-the-badge&color=b0305f" alt="License"></a> 
    <a href="https://hub.docker.com/r/d3vle0/yas-web"><img src="https://img.shields.io/docker/pulls/d3vle0/yas-web?style=for-the-badge&color=00a8fc" alt="Docker Pulls"></a> 
    <a href="https://github.com/k-atusa/Yas-Web/stargazers"><img src="https://img.shields.io/github/stars/k-atusa/Yas-Web?style=for-the-badge&color=ffd700" alt="Stars"></a> 
  </p>

  <p>
    <a href="README.md">🇺🇸 English</a> | <a href="README-ko.md">🇰🇷 한국어</a>
  </p>
</div>

## Key Model & Security Boundaries

YAS-web separates **account authentication** from **cryptographic key protection** so that compromising the server or your login credentials alone cannot expose your private key.

| Key / Secret | Purpose | Exposed to Server? | How It Is Protected & Used |
| --- | --- | --- | --- |
| **Normal Account Key (Account Password)** | Account login, session auth (JWT), account deletion, and `R0` derivation | **No** (client-side `arg2st` verifier only) | Never sent in plaintext. The browser derives a 32-byte `authVerifier` via `arg2st` (using per-user `authSalt`) and sends only the verifier to `/api/auth/*`, which the server stores salted-hashed (`HMAC-SHA3-512`). Never decrypts the PQC private key directly. |
| **Account Login Passkey (WebAuthn)** | Passwordless account login (`JWT` session access) | Public key only | Standard discoverable WebAuthn credential (no PRF required). Issues a session JWT without exposing your password or deriving `R0`. |
| **Master Key** | Encrypting/decrypting the PQC Private Key | **No** (client-only) | 32-byte (256-bit) cryptographically random Base64 key generated locally in the browser (`crypto.getRandomValues`). Derives an AES-256-GCM key via `arg2st` to wrap/unwrap the PQC private key locally. |
| **PQC Key Pair (Public / Private Key)** | End-to-end encryption & digital signatures (`pqc1`) | Public: **Yes**<br>Private: **Ciphertext only** | Public key is stored in plaintext for peer lookup. Private key is encrypted with the Master Key before upload and decrypted only in browser memory. |

### 1. Normal Account Key & Passkey Login — Server Access Control
- **Zero plaintext password transmission**: During signup, login, password re-verification, and account deletion (`/api/auth/signup`, `/api/auth/login`, `/api/auth/verify-password`, `/api/auth/delete-account`), the browser hashes your password locally via `arg2st` (`m=262144` KiB, `t=3`, `p=6` + HMAC-SHA3-512) using a per-user 32-byte `authSalt` and sends only the resulting `authVerifier`. The server stores a salted `HMAC-SHA3-512` digest (`$client-arg2st$v=1$...`) without running Argon2id on the server.
- **Passkey-only login**: Users can register discoverable WebAuthn passkeys and sign in without entering a username or password (`/api/webauthn/login-options`, `/api/webauthn/login-verify`). Account login passkeys do not require the WebAuthn `prf` extension.
- **Vault access, not decryption**: A valid login (via password verifier or passkey) grants a JWT to download your encrypted vault (`GET /api/accounts/me/vault`), **but the server, account password, and login passkey alone cannot decrypt your PQC private key**.
- **Client-side `R0` derivation**: When a passkey with Master Key binding is used, the browser derives a separate 32-byte deterministic secret `R0 = arg2st(password, r0Salt)` in memory only (using `r0Salt` ≠ `authSalt`, never sent to the server). `R0` is used exclusively for PRF-based Master Key wrapping/unwrapping.

### 2. Master Key — Client-Only (Zero-Knowledge)
- **Never leaves the browser**: The Master Key is a 32-byte CSPRNG random secret encoded as 44-character Base64 generated strictly client-side. It is **never transmitted to or stored on the server** in plaintext.
- **Root secret for your Private Key**: The browser derives an AES-256-GCM key from the Master Key via `arg2st` (`iterations=3`, `memoryCost=262144`, `parallelism=6`, `keyLength=32`, `hash="SHA3-512"`) to encrypt and decrypt your PQC private key locally. Only `{ cipherText, iv }` and `kdf` metadata are uploaded to the server, and the backend exposes no decryption endpoint.
- **Impact of compromise**: Even if the server database, TLS termination, or your account credentials + JWT are compromised, an attacker still cannot decrypt your stored PQC private key without the Master Key.
- **Multi-device WebAuthn Passkey PRF binding (`R0 + Ri`)**: To unlock your private key without re-entering the Master Key each time, you can bind a WebAuthn passkey that supports the `prf` extension. Client-side, the browser combines `R0` (from your account password) and `Ri` (the hardware authenticator's WebAuthn PRF output) via `arg2st` to wrap the Master Key with AES-256-GCM. Only this wrapped blob (`encryptedMasterKey: { cipherText, iv, salt }`) is stored on the server; unwrapping it requires **both** your account password (`R0`) and your physical passkey (`Ri`).

### 3. PQC Key Pair (Public & Private Key)
- **Public Key**: Stored in plaintext on the server (`GET /api/accounts/username/{username}`) so peers can encrypt messages/files for you and verify signatures.
- **Private Key**: Decrypted strictly in browser memory from the fetched vault and automatically cleared after 60 seconds, on tab switch, or when the page becomes hidden.

## Installation

### 1. Docker Compose (Recommended)
Prerequisites: Docker and Docker Compose v2.

The container image (`d3vle0/yas-web:latest`) is a lightweight Alpine multi-arch image (`linux/amd64`, `linux/arm64`) and persists the SQLite database in `./data`.

1. Create `docker-compose.yml`
   ```yaml
   services:
     yas-web:
       image: d3vle0/yas-web:latest
       container_name: yas-web
       restart: unless-stopped
       ports:
         - "4000:4000"
       environment:
         # Domain name for WebAuthn passkeys (e.g. example.com in production)
         DOMAIN: localhost
         # Optional; a random 32-byte secret is generated in memory if omitted.
         # JWT_SECRET: change-this-to-a-random-secret-key
       volumes:
         - ./data:/app/data
   ```

2. Start the service (accessible at `http://localhost:4000` by default):
   ```bash
   docker compose up -d
   ```

### 2. Pre-built Binary

1. Download the binary matching your platform from the [GitHub Releases](https://github.com/k-atusa/YAS-web/releases) page.

2. Grant execution permission (Linux / macOS):
   ```bash
   chmod +x yas-web*
   ```

3. Run the binary (starts both backend API & embedded frontend on default `http://localhost:4000`):
   ```bash
   # Linux / macOS (wildcard matches any downloaded version)
   ./yas-web-*

   # Windows (PowerShell / Command Prompt)
   .\yas-web-*.exe
   ```

   *(Optional)* To customize settings, create a `.env` file in the same directory as the binary (see [`.env.example`](.env.example)).

### 3. Manual Build from Source
Prerequisites: Go 1.26+ and Node.js 18+.

The compiled frontend (`index.html`, JS, CSS) is embedded directly into the Go binary via `embed.FS`.

```bash
# 1. Build frontend
cd frontend && npm install && npm run build && cd ..

# 2. Build Go single-binary with embedded frontend
cd backend && CGO_ENABLED=0 go build -ldflags="-s -w" -o ../yas-web-$(go env GOOS)-$(go env GOARCH) ./cmd/server && cd ..

# 3. Run the compiled binary for your current OS & architecture
./yas-web-*
```

*(Optional)* To customize settings, create a `.env` file in the project root (see [`.env.example`](.env.example)).

*(SQLite database is automatically stored in `./data/yas-web.db`)*
