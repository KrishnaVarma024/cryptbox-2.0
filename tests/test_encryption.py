"""
Unit tests for cryptbox.encryption.FileEncryptor (AES-256-GCM).
"""

import os
import sys
from pathlib import Path

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptbox.encryption import FileEncryptor


def test_encrypt_decrypt_bytes_round_trip():
    encryptor = FileEncryptor()
    plaintext = b"unit test payload"
    password = "correct-password"

    encrypted = encryptor.encrypt_bytes(plaintext, password)
    decrypted = encryptor.decrypt_bytes(encrypted, password)

    assert decrypted == plaintext


def test_encrypted_output_format_has_expected_overhead():
    encryptor = FileEncryptor()
    plaintext = b"x" * 100
    encrypted = encryptor.encrypt_bytes(plaintext, "pw")

    overhead = encryptor.SALT_SIZE + encryptor.NONCE_SIZE + encryptor.TAG_SIZE
    assert len(encrypted) == len(plaintext) + overhead


def test_wrong_password_raises():
    encryptor = FileEncryptor()
    encrypted = encryptor.encrypt_bytes(b"secret", "right-password")

    try:
        encryptor.decrypt_bytes(encrypted, "wrong-password")
        assert False, "expected decryption to fail"
    except Exception as e:
        assert "Decryption failed" in str(e)


def test_two_encryptions_of_same_plaintext_differ():
    """Random salt/nonce mean ciphertext should not be deterministic."""
    encryptor = FileEncryptor()
    a = encryptor.encrypt_bytes(b"same input", "pw")
    b = encryptor.encrypt_bytes(b"same input", "pw")
    assert a != b


def test_encrypt_decrypt_file_round_trip(tmp_path):
    encryptor = FileEncryptor()
    plain = tmp_path / "plain.txt"
    enc = tmp_path / "plain.enc"
    dec = tmp_path / "plain.dec"

    plain.write_text("hello from a real file on disk")
    encryptor.encrypt_file(str(plain), str(enc), "file-password")
    encryptor.decrypt_file(str(enc), str(dec), "file-password")

    assert dec.read_text() == plain.read_text()
    assert enc.read_bytes() != plain.read_bytes()


def test_tampered_ciphertext_is_rejected(tmp_path):
    encryptor = FileEncryptor()
    plain = tmp_path / "plain.txt"
    enc = tmp_path / "plain.enc"
    dec = tmp_path / "plain.dec"

    plain.write_text("integrity matters")
    encryptor.encrypt_file(str(plain), str(enc), "pw")

    data = bytearray(enc.read_bytes())
    data[-1] ^= 0xFF  # flip a bit in the ciphertext/tag
    enc.write_bytes(bytes(data))

    try:
        encryptor.decrypt_file(str(enc), str(dec), "pw")
        assert False, "expected GCM tag verification to fail"
    except Exception:
        pass
