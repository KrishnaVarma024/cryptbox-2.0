# Architecture

Cryptbox 2.0 is a client-side encrypted virtual filesystem. Every cryptographic
operation happens on the user's machine; only ciphertext, signatures, and
encrypted metadata are ever written to the synced cloud folder (Dropbox,
iCloud Drive, etc.). This is what the paper calls a **zero-knowledge**
storage model: the cloud provider stores bytes it cannot read.

```
                    ┌─────────────────────────┐
                    │   User (you)            │
                    └────────────┬────────────┘
                                 │
              ┌──────────────────┼──────────────────┐
              │                                     │
    ┌─────────▼─────────┐               ┌───────────▼───────────┐
    │   cryptbox CLI     │               │   Web Dashboard        │
    │   (Click, main.py) │               │   (Flask, dashboard.py)│
    └─────────┬─────────┘               └───────────┬───────────┘
              │                                     │
              │            ┌────────────────────────┘
              │            │
    ┌─────────▼────────────▼───────────────────────────────────┐
    │                 Cryptographic Core                        │
    │                                                            │
    │   FileEncryptor        RSAKeyManager      DigitalSignature │
    │   (AES-256-GCM)         (RSA-2048/4096)    (RSA-PSS/SHA256)│
    │                                                            │
    │   MetadataManager       ConfigManager      SecureSharing   │
    │   (encrypted filename/  (passwords, mount  (RSA-wrapped    │
    │    MIME/attrs)           point, prefs)      password       │
    │                                              bundles)      │
    └───────────────────────────┬───────────────────────────────┘
                                 │
                    ┌────────────▼────────────┐
                    │  CryptboxFS (FUSE layer) │
                    │  transparent encrypt-on- │
                    │  write / decrypt-on-open │
                    └────────────┬────────────┘
                                 │
                    ┌────────────▼────────────┐
                    │  Local encrypted storage │
                    │  (*.enc, *.sig)          │
                    └────────────┬────────────┘
                                 │
                    ┌────────────▼────────────┐
                    │  Cloud sync (Dropbox,    │
                    │  iCloud, etc.) - ciphertext
                    │  only, never plaintext   │
                    └──────────────────────────┘
```

## Module map

| Module | File | Responsibility |
|---|---|---|
| CLI | `cryptbox/main.py` | `init`, `mount`, `unmount`, `status`, `export-key`, `share`, `receive` commands (Click). |
| Web dashboard | `gui/dashboard.py` + `gui/templates/index.html` | Flask API + single-page UI over the same crypto core, so no FUSE mount is required to encrypt/decrypt/share files. |
| Encryption engine | `cryptbox/encryption.py` | `FileEncryptor` — AES-256-GCM authenticated encryption for file contents. |
| Key management | `cryptbox/key_manager.py` | `RSAKeyManager` — RSA key generation, persistence, OAEP encryption, PSS-style signing primitives. |
| Digital signatures | `cryptbox/signature.py` | `DigitalSignature` / `SignatureVerifier` — sign and verify file integrity with RSA + SHA-256. |
| Secure sharing | `cryptbox/sharing.py` | `SecureSharing` / `KeyExchange` — wraps a file's AES password with each recipient's RSA public key into a portable `.json` bundle. |
| Metadata protection | `cryptbox/metadata.py` | `MetadataManager` / `DirectoryMetadataManager` — encrypts filenames, MIME types, timestamps, and directory structure separately from file content. |
| Configuration | `cryptbox/config_manager.py` | `ConfigManager` — default/per-file passwords, mount point, encrypted storage path, preferences (all in `~/.cryptbox/config.json`). |
| File handles | `cryptbox/file_manager.py` | `DecryptedFileManager` / `OpenDecryptedFile` — manages temp decrypted copies, encrypts-on-close, verifies signatures on open. |
| FUSE filesystem | `cryptbox/filesystem.py` | `CryptboxFS` — implements the FUSE `Operations` interface so the encrypted store behaves like a normal mounted folder. |
| Crypto primitives | `utils/crypto_utils.py` | PBKDF2-HMAC-SHA256 key derivation, salt/nonce generation, SHA-256 hashing, constant-time comparison. |

## Two front ends, one crypto core

The FUSE mount (`cryptbox mount`) and the Flask dashboard are two different
interfaces over the **same** `FileEncryptor` / `RSAKeyManager` /
`DigitalSignature` core:

- The **FUSE mount** gives you a folder that behaves like any other folder —
  open a file in it and Cryptbox transparently decrypts it to a temp file;
  save and it re-encrypts on close. This needs libfuse/macFUSE and OS-level
  mount permissions.
- The **web dashboard** needs neither FUSE nor a mount point — it uploads a
  file, encrypts/decrypts it with the same core, and streams the result back
  for download. This is what the [live demo](../web-demo/index.html)'s
  in-browser reimplementation mirrors (see below).

## The live demo vs. the real thing

[`web-demo/index.html`](../web-demo/index.html) reimplements *only*
`FileEncryptor` (AES-256-GCM + PBKDF2) using the browser's native
`crypto.subtle`, with a byte-identical container format
(`salt[16] || nonce[12] || tag[16] || ciphertext`). It's a safe, zero-backend
way to try the core encryption on GitHub Pages. It intentionally does **not**
reimplement RSA key management, secure sharing, signatures, or the FUSE
mount — for those, run the real Python project locally (see the main
[README](../README.md)).

## Data flow: encrypting a file end to end

1. User picks a file + password (CLI, dashboard, or FUSE `write`).
2. `FileEncryptor` generates a random 16-byte salt and 12-byte nonce, derives
   a 256-bit key from the password via PBKDF2-HMAC-SHA256 (100,000
   iterations), and encrypts with AES-256-GCM.
3. The output (`salt || nonce || tag || ciphertext`) is written as `<name>.enc`.
4. If RSA keys exist, `DigitalSignature` signs the ciphertext with RSA-PSS/SHA-256
   and writes `<name>.enc.sig`.
5. `MetadataManager` encrypts the original filename/MIME type/attributes
   separately, so directory listings on the cloud side reveal nothing.
6. Only `.enc`, `.sig`, and encrypted metadata are synced to the cloud folder.

## Data flow: sharing a file with another user

1. Alice and Bob each run `cryptbox export-key` (or the dashboard's
   "Export Public Key") to exchange RSA public keys out-of-band.
2. Alice calls `share_file()` / the "Create Share Bundle" action: her file's
   password is encrypted with Bob's RSA public key (`PKCS1_OAEP`) and written
   into a `<file>.sharing_bundle.json` bundle, keyed by a hash of Bob's
   public key.
3. Alice can send that bundle over any channel — email, Slack, even a public
   gist — since only Bob's private key can unwrap the password inside it.
4. Bob calls `receive_shared_file()` / "Receive Bundle": his `RSAKeyManager`
   decrypts the password and stores it in his own local config against that
   file path. He can now decrypt the shared `.enc` file himself.

See [`security_analysis.md`](security_analysis.md) for the threat model this
design is built against.
