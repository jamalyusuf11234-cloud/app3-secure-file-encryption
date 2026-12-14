# Application 3 – Secure File Encryption & Decryption

Flask web application behind an Nginx ingress controller, running in Docker. Users sign in, upload a file to be encrypted at rest, and later decrypt and download their own files.

## Security controls
- AES-256-GCM encryption at rest, random 96-bit nonce per file, owner bound as associated data (tamper detection)
- Encryption key, session key and user password hashes supplied as Docker secrets (never in the image or repository)
- Login with notice banner, PBKDF2-SHA256 password hashes, lockout after 3 failures, 15-minute session timeout, CSRF tokens, per-user file access
- Structured audit logging (event, outcome, user, client IP, UTC time)
- HTTPS only: TLS 1.2/1.3 with NIST SP 800-52 AES-GCM cipher suites, HTTP 301 redirect, HSTS, CSP and isolation headers, server version hidden
- Non-root containers, gunicorn, read-only filesystems, all capabilities dropped, no-new-privileges, internal backend network

## Running locally
Create the secrets and certificate (not included in this repository):
- `secrets/encryption_key` – 64 hex characters (256-bit key)
- `secrets/flask_secret_key` – random hex string
- `secrets/users` – `username:pbkdf2:sha256:600000$salt$hash` per line
- `certs/tls.crt` and `certs/tls.key` – TLS certificate and private key

Then run `docker compose up -d --build` and browse to https://localhost
