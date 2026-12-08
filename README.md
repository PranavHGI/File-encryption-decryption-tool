<div align="center">

# Keyfold

**Password-protected file encryption with a built-in recovery key.**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white)
![Encryption](https://img.shields.io/badge/Encryption-AES--256--GCM%20%7C%20ChaCha20-0f6b6b)
![License](https://img.shields.io/badge/License-MIT-green)

</div>

Keyfold is a web application that encrypts and decrypts files with a password. You choose the algorithm, and a one-time **recovery key** makes sure a forgotten password does not mean lost data.

## Contents

- [Features](#features)
- [Tech stack](#tech-stack)
- [How it works](#how-it-works)
- [Supported algorithms](#supported-algorithms)
- [Getting started](#getting-started)
- [Usage](#usage)
- [API routes](#api-routes)
- [Testing](#testing)
- [Security model](#security-model)
- [Project structure](#project-structure)
- [Roadmap](#roadmap)
- [Author](#author) · [License](#license)

## Features

| | |
|---|---|
| **Multiple algorithms** | AES-256-GCM, ChaCha20-Poly1305, AES-256-CBC + HMAC-SHA256 |
| **Strong key derivation** | PBKDF2-HMAC-SHA256 (600,000 rounds) or scrypt, with a random salt per file |
| **Recovery key** | A random 256-bit key shown once that can unlock the file if the password is lost |
| **Password reset** | Set a new password with the recovery key or the old password, without re-encrypting the file |
| **Tamper detection** | A wrong password or any changed byte makes decryption fail |
| **Smart `.enc` detection** | Dragging or selecting a `.enc` file automatically inspects its header and flags recovery-key availability |
| **Interactive workbench** | Drag-and-drop file zone, upload progress bar, light/dark theme toggle, and keyboard shortcuts (`1`–`4`, `Esc`) |
| **Password tools** | Live password-strength meter, match indicator, show/hide toggle, and CSPRNG password generator |
| **Live envelope blueprint** | Interactive binary layout diagram (`Prefix \| Salt \| PW Slot \| RK Slot \| IV \| Ciphertext`) and cipher/KDF guide |
| **Activity history** | Filterable, searchable log of filename, size, action, algorithm, result and relative time. No secrets are stored |
| **Guess protection** | 8 failed attempts per 10 minutes per IP, then a wait |
| **No server storage** | Files are processed in memory and returned straight to the user |

## Tech stack

| Layer | Technology |
|---|---|
| Language | Python 3 |
| Frontend | HTML, CSS, Bootstrap 5, JavaScript |
| Backend | Flask |
| Cryptography | Python `cryptography` library |
| Database | SQLite through Flask-SQLAlchemy |
| Tooling | VS Code, Git, GitHub |

## How it works

Keyfold uses **envelope encryption**:

1. A random 256-bit **data key** encrypts the file with the chosen algorithm.
2. The data key is **locked twice**: once with a key derived from the password, and once with a random **recovery key**.
3. Both locked copies are stored in the file header. Either credential can open the data key, which opens the file.

```
Browser (HTML, CSS, Bootstrap, JS)
        |  file + password or recovery key
        v
Flask backend (app.py): validation, attempt limit, routes
        |                                    |
        v                                    v
Crypto engine (crypto_engine.py)      SQLite (activity log only)
        |
        v
Encrypted .enc file returned to the user
```

**If the password is lost**, use the recovery key on the Decrypt tab, or on the Reset password tab to set a new password. If the file was encrypted without a recovery key and the password is lost, the file cannot be recovered by anyone. This is by design.

### File format

```
prefix (12 B) | salt (16 B) | password slot (60 B) | recovery slot (60 B, optional) | IV | ciphertext + tag
```

The prefix holds the format version, algorithm and key-derivation settings. These values are authenticated, so changing any of them breaks decryption.

## Supported algorithms

| Algorithm | Type | Notes |
|---|---|---|
| AES-256-GCM | Authenticated encryption | Default. Fast on most hardware |
| ChaCha20-Poly1305 | Authenticated encryption | Fast without AES hardware support |
| AES-256-CBC + HMAC-SHA256 | Encrypt-then-MAC | The MAC is checked before decryption |

| Key derivation | Settings |
|---|---|
| PBKDF2-HMAC-SHA256 | 600,000 iterations |
| scrypt | N = 2^15, r = 8, p = 1 |

## Getting started

**Requirements:** Python 3.9 or newer and Git.

```bash
git clone https://github.com/PranavHGI/File-encryption-decryption-tool.git
cd File-encryption-decryption-tool
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux / macOS
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000**. The page loads Bootstrap and fonts from the internet, so connect once for the first load.

## Usage

| Tab | What to do |
|---|---|
| **Encrypt** | Drop or choose a file, enter or generate a strong password, pick an algorithm & KDF, keep "Create a one-time recovery key" checked, and copy or download the key shown |
| **Decrypt** | Drop or choose the `.enc` file (metadata is auto-detected), then unlock with your password or **Recovery key** |
| **Reset password** | Drop or choose the `.enc` file, authenticate with the recovery key or current password, and set & confirm a new password |
| **File details** | Drop or choose any `.enc` file to immediately inspect its format version, algorithm, KDF, size, and recovery-key status |

## API routes

| Method | Route | Purpose |
|---|---|---|
| GET | `/` | Web interface |
| POST | `/encrypt` | Encrypt a file |
| POST | `/decrypt` | Decrypt a file |
| POST | `/reset` | Set a new password |
| POST | `/inspect` | Read file details |
| GET | `/history` | Last 20 activities |

## Testing

```bash
python -m unittest test_crypto -v
```

The 10 tests cover every algorithm and key-derivation method, wrong passwords, tampering, the recovery key, password reset, and invalid input.

## Security model

**Protects against**
- Someone reading a file that was lost, stolen or shared over an insecure channel
- Silent modification of an encrypted file
- Reuse of keys, salts or IVs, since all are random per file
- Online password guessing through the attempt limiter

**Limits**
- Passwords, recovery keys and keys are never stored, so forgotten credentials cannot be reset by the server
- Files are limited to **50 MB** because they are processed in memory
- Use **HTTPS** if you host it online, since the password is sent to the server
- The attempt limiter keeps counts in memory, so it suits a single server process
- This is a learning and portfolio project and has not had an independent security audit

## Project structure

```
app.py            Flask routes, attempt limiter, activity log
crypto_engine.py  All encryption code (no Flask inside)
templates/        index.html
static/           style.css, app.js
test_crypto.py    Unit tests for the crypto engine
requirements.txt  Python packages
```

## Roadmap

- [x] Password-strength meter
- [ ] User accounts and login
- [ ] Streaming encryption for large files
- [ ] Argon2id as a third key-derivation option
- [ ] Docker setup

## Author

**Pranav A. Agalgave** · [GitHub](https://github.com/PranavHGI)

## License

Released under the MIT License. See [LICENSE](LICENSE).
