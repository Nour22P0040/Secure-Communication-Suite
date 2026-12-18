# Secure Communication Suite

An end-to-end encrypted chat and file-transfer application in Python, built for CSE461: Cryptography and Security (Ain Shams University). It uses AES-256-GCM, RSA-3072 (OAEP and PSS), SHA-256 and Argon2id.

## Running the suite

Requires Python 3.10 or newer. Run all commands from the project folder.

1. Install the requirements:

   ```
   pip install -r requirements.txt
   ```

2. Start the server and leave it running:

   ```
   python -m networking.server
   ```

   On the first start it asks you to choose a passphrase (at least 8 characters) that protects its private key. Enter the same passphrase on later starts. The server then prints its key fingerprint.

3. In another terminal, start the application once per user:

   ```
   python main.py
   ```

   Sign up and log in. On the first connection, check that the fingerprint shown matches the one the server printed, then confirm it.

4. Type a partner's username and click **New chat**. Messages and files are encrypted end to end.

## Running the tests

```
python -m pytest
```

## Project structure

| Path | Contents |
|---|---|
| `main.py` | Application entry point |
| `crypto_modules/` | AES-256-GCM, file encryption, encryption worker, RSA, SHA-256 |
| `authentication/` | Registration, login, sessions |
| `key_management/` | Session key generation, wrapping, rotation, revocation |
| `database/` | SQLite storage |
| `networking/` | Secure channel, server, client |
| `gui/` | Login, chats and session keys pages |
| `tests/` | Automated tests |
| `docs/` | Project report |

The server creates `server_key.pem` (its private key) and `scs_server.db` (its database) in the project folder. Do not share or commit them.
