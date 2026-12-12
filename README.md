# Cryptographic Encryption Vault

A local educational demonstration of authenticated directory archives. Two fictional files, including a nested file, are compressed into an archive and encrypted with AES-256-GCM. A random data key is wrapped using PBKDF2-HMAC-SHA256 (600,000 iterations) and AES-GCM, separately for the master and recovery passphrases. The recovery backup is encrypted, not a plaintext key.

## Usage

Install `cryptography` if needed, then run:

```
python vault.py setup
python vault.py encrypt
python vault.py restore
python vault.py recover
python vault.py verify
python -m unittest test_vault -v
```

Use two distinct fictional passphrases of at least 16 characters. Restore uses the master passphrase; recover uses the separate recovery passphrase and encrypted backup. Keep backups separately protected in real applications. Never publish keys or actual credentials.

## Limitations

Only the two designated demo files are supported, each at most 4096 bytes. This is not a general-purpose directory encryption tool. Originals are preserved and existing outputs are not overwritten. Archive encryption authenticates content; SHA-256 comparisons demonstrate successful restoration. The demo does not handle arbitrary directory trees, crash-safe transactions, or production key management.
