# Security Analysis

## Threat model

Cryptbox 2.0 assumes:

- **The cloud storage provider is untrusted.** Dropbox, iCloud, or any
  synced folder may be compromised, subpoenaed, or simply curious. It must
  never see plaintext file contents, filenames, or attributes.
- **The network is untrusted.** Sharing bundles may travel over insecure
  channels (email, chat, a public link).
- **The user's own machine, while it holds decrypted data, is trusted.**
  Cryptbox does not defend against a compromised endpoint, a keylogger, or
  physical access to an unlocked machine — that's outside the scope of a
  client-side encryption tool.
- **Passwords are chosen by the user.** Cryptbox enforces a minimum length
  (8 characters, see `cryptbox init`) but cannot force a *strong* password.

## What's actually implemented (verified against `cryptbox/*.py`)

| Property | Mechanism | Parameters |
|---|---|---|
| Confidentiality of file contents | AES-256-GCM | 256-bit key, 96-bit nonce, 128-bit auth tag - see `cryptbox/encryption.py` |
| Key derivation from password | PBKDF2-HMAC-SHA256 | 100,000 iterations, 16-byte random salt per file - see `utils/crypto_utils.py::derive_key` |
| Integrity / tamper detection of contents | AES-GCM authentication tag | Any bit flip in ciphertext, salt, or nonce fails `decrypt_and_verify` |
| Integrity / authenticity of the *encrypted file itself* | RSA-PSS signatures over SHA-256 | `cryptbox/signature.py` - detects modification even if somehow re-encrypted with a known password |
| Confidentiality of filenames/MIME/attrs | AES-256-GCM over a JSON blob | `cryptbox/metadata.py`, keyed by a PBKDF2-derived metadata key |
| Password distribution to other users | RSA-OAEP | Default RSA-2048 keypair per user - see `cryptbox/key_manager.py` and `cryptbox/sharing.py` |
| Key confidentiality at rest | Filesystem permissions | Private key written with mode `0600` in `RSAKeyManager.save_keys()` |

Every one of these claims is exercised by an automated test in `tests/` - see
`tests/test_encryption.py`, `test_key_manager.py`, `test_signature.py`,
`test_phase1.py`-`test_phase3.py` - including negative cases (wrong password,
tampered ciphertext, tampered file after signing, mismatched keypairs).

## Known limitations and honest gaps

Being upfront about these is more useful than pretending they don't exist:

- **RSA key size vs. the published paper.** The IEEE ICSFT 2026 paper
  describes RSA-**4096** for signing and password sharing. The current
  default in `RSAKeyManager.generate_keys()` / `cryptbox init --key-size` is
  RSA-**2048**. 2048-bit RSA is still considered secure for the foreseeable
  future by NIST guidance, but bumping the default to 4096 (at the cost of
  slower key generation and larger sharing bundles) would bring the code in
  line with the paper. Tracked as a roadmap item below.
- **No forward secrecy.** A single password compromise decrypts every past
  and future version of a file encrypted with that password. There's no
  key-rotation or ratcheting scheme yet.
- **No password strength enforcement beyond length.** `cryptbox init`
  requires 8+ characters but doesn't check entropy, dictionary words, or
  reuse. PBKDF2 at 100k iterations raises the cost of brute-forcing a weak
  password but doesn't eliminate the risk of a weak password.
- **Metadata key derivation uses a fixed, hardcoded salt** (`b"metadata_salt_v2"`
  in `MetadataManager`) rather than a random per-installation salt. This is
  weaker than the per-file random salts used for file contents and is a
  reasonable target for a future hardening pass.
- **No authenticated key exchange for sharing.** `SecureSharing` trusts that
  the public key you imported really belongs to the person you think it
  does (classic PKI trust-on-first-use problem - there's no certificate
  authority or web-of-trust layer here).
- **The FUSE layer does not encrypt directory *structure* metadata beyond
  what `DirectoryMetadataManager` explicitly manages** - directory entry
  counts and file sizes are still visible at the filesystem level to
  anything with local access to the encrypted store (though not to the
  cloud provider, since only ciphertext blobs sync).

## Roadmap

- [ ] Default to RSA-4096 (matching the published paper) with RSA-2048 kept
      as an explicit opt-in for speed-sensitive use cases.
- [ ] Move metadata key derivation to a random, stored-per-installation salt.
- [ ] Add an optional Argon2id path for password-based key derivation.
- [ ] Add a lightweight trust model for sharing (key fingerprints shown to
      the user, TOFU warnings on change).

## Reporting a vulnerability

This is an academic/portfolio project, not a production security product.
If you find an issue, please open a GitHub issue describing it - there is no
formal disclosure program.
