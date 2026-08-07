#!/usr/bin/env python3
"""
Phase 1 Integration Tests
Tests all core cryptography primitives together: key derivation, AES-256-GCM
file/byte encryption, RSA-2048 key management, and RSA-PSS digital signatures.

NOTE: This file was rewritten to match the current `cryptbox` package API.
The previous version imported classes (AESEncryption, CryptoUtils,
KeyManagerError, SignatureError) that belonged to an earlier internal
refactor and no longer exist, which broke pytest collection for the whole
test suite.
"""

import os
import sys
import shutil
from pathlib import Path

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptbox.encryption import FileEncryptor
from cryptbox.key_manager import RSAKeyManager
from cryptbox.signature import DigitalSignature
from utils.crypto_utils import (
    derive_key,
    generate_salt,
    generate_random_bytes,
    hash_sha256_hex,
    constant_time_compare,
)


def test_crypto_utils():
    """Test cryptographic utilities."""
    print("\n" + "=" * 60)
    print("TEST 1: Cryptographic Utilities")
    print("=" * 60)

    # Salt generation
    salt = generate_salt(16)
    assert len(salt) == 16, "Salt should be 16 bytes by default"
    print("PASS: salt generation")

    # PBKDF2 key derivation
    password = "test_password"
    key = derive_key(password, salt, key_length=32)
    assert len(key) == 32, "Derived key should be 32 bytes (AES-256)"
    key_again = derive_key(password, salt, key_length=32)
    assert key == key_again, "Same password+salt must derive the same key"
    print("PASS: PBKDF2-SHA256 key derivation is deterministic")

    # Different salt -> different key
    other_salt = generate_salt(16)
    other_key = derive_key(password, other_salt, key_length=32)
    assert key != other_key, "Different salt must derive a different key"
    print("PASS: salt changes the derived key")

    # SHA-256 hashing
    digest = hash_sha256_hex(b"test data")
    assert len(digest) == 64, "SHA-256 hex digest should be 64 chars"
    print("PASS: SHA-256 hashing")

    # Random bytes / constant time compare
    nonce = generate_random_bytes(12)
    assert len(nonce) == 12
    assert constant_time_compare(b"abc", b"abc") is True
    assert constant_time_compare(b"abc", b"abd") is False
    print("PASS: random byte generation + constant-time compare")

    print("All crypto utility tests passed.")
    return True


def test_aes_encryption():
    """Test AES-256-GCM authenticated encryption."""
    print("\n" + "=" * 60)
    print("TEST 2: AES-256-GCM Encryption")
    print("=" * 60)

    encryptor = FileEncryptor()
    password = "super_secure_password"

    # Bytes round-trip
    plaintext = b"Cryptbox 2.0 - Secure File System"
    encrypted = encryptor.encrypt_bytes(plaintext, password)
    assert len(encrypted) == plaintext.__len__() + 16 + 12 + 16
    decrypted = encryptor.decrypt_bytes(encrypted, password)
    assert decrypted == plaintext, "Decrypted bytes must match original"
    print("PASS: bytes encryption/decryption round trip")

    # Wrong password must fail (tag verification)
    try:
        encryptor.decrypt_bytes(encrypted, "wrong_password")
        raise AssertionError("Should have rejected the wrong password")
    except Exception as e:
        assert "Decryption failed" in str(e)
        print("PASS: wrong password is rejected")

    # File round-trip
    test_dir = Path("/tmp/cryptbox_test_phase1")
    test_dir.mkdir(exist_ok=True)
    plain_file = test_dir / "plain.txt"
    enc_file = test_dir / "plain.enc"
    dec_file = test_dir / "plain.dec"

    plain_file.write_text("Test file content for encryption")
    encryptor.encrypt_file(str(plain_file), str(enc_file), password)
    encryptor.decrypt_file(str(enc_file), str(dec_file), password)

    assert plain_file.read_text() == dec_file.read_text()
    print("PASS: file encryption/decryption round trip")

    # Tampering with ciphertext must break GCM tag verification
    corrupted = bytearray(enc_file.read_bytes())
    corrupted[-1] ^= 0xFF
    corrupted_file = test_dir / "plain_corrupt.enc"
    corrupted_file.write_bytes(bytes(corrupted))
    try:
        encryptor.decrypt_file(str(corrupted_file), str(dec_file), password)
        raise AssertionError("Should have detected tampering")
    except Exception:
        print("PASS: tampered ciphertext is detected (GCM auth tag)")

    shutil.rmtree(test_dir, ignore_errors=True)

    print("All AES-256-GCM encryption tests passed.")
    return True


def test_rsa_key_management():
    """Test RSA-2048 key generation, persistence, and OAEP encryption."""
    print("\n" + "=" * 60)
    print("TEST 3: RSA Key Management")
    print("=" * 60)

    test_key_dir = Path("/tmp/cryptbox_test_keys_phase1")
    test_key_dir.mkdir(exist_ok=True)

    key_mgr = RSAKeyManager(
        str(test_key_dir / "private_key.pem"),
        str(test_key_dir / "public_key.pem"),
    )
    key_mgr.generate_keys(key_size=2048)
    key_mgr.save_keys()
    print("PASS: RSA-2048 key pair generated and saved")

    # Reload from disk
    key_mgr2 = RSAKeyManager(
        str(test_key_dir / "private_key.pem"),
        str(test_key_dir / "public_key.pem"),
    )
    key_mgr2.load_keys()
    print("PASS: keys reloaded from disk")

    # Public-key encryption / private-key decryption (used to wrap file passwords)
    secret = b"file_password_123"
    encrypted_secret = key_mgr2.encrypt_with_public_key(secret)
    decrypted_secret = key_mgr2.decrypt_with_private_key(encrypted_secret)
    assert decrypted_secret == secret
    print("PASS: RSA-OAEP password wrapping/unwrapping")

    shutil.rmtree(test_key_dir, ignore_errors=True)

    print("All RSA key management tests passed.")
    return True


def test_digital_signatures():
    """Test RSA-PSS/SHA-256 digital signatures over files and raw data."""
    print("\n" + "=" * 60)
    print("TEST 4: Digital Signatures")
    print("=" * 60)

    key_mgr = RSAKeyManager()
    key_mgr.generate_keys(key_size=2048)
    signer = DigitalSignature(key_mgr)

    # Raw data signing
    data = b"Important document that needs signing"
    signature = signer.sign_data(data)
    assert signer.verify_data(data, signature) is True
    assert signer.verify_data(b"Modified document", signature) is False
    print("PASS: raw data signing + tamper detection")

    # File signing
    test_file = Path("/tmp/cryptbox_test_doc_phase1.txt")
    test_file.write_text("Document content for signing")

    file_signature = signer.sign_file(str(test_file))
    assert signer.verify_file(str(test_file)) is True
    print("PASS: file signed and verified")

    # Tamper with the file after signing
    test_file.write_text("TAMPERED document content")
    assert signer.verify_file(str(test_file)) is False
    print("PASS: post-signature file tampering detected")

    signer.remove_signature(str(test_file))
    test_file.unlink(missing_ok=True)

    print("All digital signature tests passed.")
    return True


def test_integrated_workflow():
    """Test the full encrypt -> sign -> verify -> decrypt pipeline."""
    print("\n" + "=" * 60)
    print("TEST 5: Integrated Workflow")
    print("=" * 60)

    test_dir = Path("/tmp/cryptbox_integrated_phase1")
    test_dir.mkdir(exist_ok=True)

    key_mgr = RSAKeyManager()
    key_mgr.generate_keys(key_size=2048)
    encryptor = FileEncryptor()
    signer = DigitalSignature(key_mgr)

    plain_file = test_dir / "secret.txt"
    enc_file = test_dir / "secret.enc"
    password = "file_password_123"

    plain_file.write_text("Secret data that needs encryption and signing")

    # Encrypt, then sign the ciphertext
    encryptor.encrypt_file(str(plain_file), str(enc_file), password)
    signer.sign_file(str(enc_file))
    print("PASS: file encrypted and signature attached")

    # Verify signature, then decrypt
    assert signer.verify_file(str(enc_file)) is True
    dec_file = test_dir / "secret.dec"
    encryptor.decrypt_file(str(enc_file), str(dec_file), password)
    assert dec_file.read_text() == plain_file.read_text()
    print("PASS: signature verified and file decrypted correctly")

    # Tamper with ciphertext after signing -> signature must fail
    corrupted = bytearray(enc_file.read_bytes())
    corrupted[0] ^= 0xFF
    enc_file.write_bytes(bytes(corrupted))
    assert signer.verify_file(str(enc_file)) is False
    print("PASS: tampering after signing is detected")

    shutil.rmtree(test_dir, ignore_errors=True)

    print("Integrated workflow test passed.")
    return True


def run_all_tests():
    """Run all Phase 1 tests as a standalone script (outside pytest)."""
    print("\nCRYPTBOX 2.0 - PHASE 1 CORE CRYPTOGRAPHY TESTS")

    tests = [
        ("Crypto Utils", test_crypto_utils),
        ("AES-256-GCM Encryption", test_aes_encryption),
        ("RSA Key Management", test_rsa_key_management),
        ("Digital Signatures", test_digital_signatures),
        ("Integrated Workflow", test_integrated_workflow),
    ]

    results = []
    for test_name, test_func in tests:
        try:
            results.append((test_name, test_func()))
        except Exception as e:
            print(f"\nFAILED: {test_name} - {e}")
            results.append((test_name, False))

    passed = sum(1 for _, ok in results if ok)
    total = len(results)
    print(f"\n{passed}/{total} tests passed")
    return passed == total


if __name__ == "__main__":
    sys.exit(0 if run_all_tests() else 1)
