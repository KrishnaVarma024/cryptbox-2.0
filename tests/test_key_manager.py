"""
Unit tests for cryptbox.key_manager.RSAKeyManager.
"""

import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptbox.key_manager import RSAKeyManager


def test_generate_keys_creates_keypair():
    mgr = RSAKeyManager()
    mgr.generate_keys(key_size=2048)

    assert mgr.get_private_key() is not None
    assert mgr.get_public_key() is not None


def test_public_key_export_import_round_trip():
    mgr = RSAKeyManager()
    mgr.generate_keys(key_size=2048)
    pem = mgr.export_public_key()

    other = RSAKeyManager()
    other.import_public_key(pem)

    assert other.get_public_key().export_key() == mgr.get_public_key().export_key()


def test_encrypt_with_public_decrypt_with_private():
    mgr = RSAKeyManager()
    mgr.generate_keys(key_size=2048)

    secret = b"a file password worth protecting"
    ciphertext = mgr.encrypt_with_public_key(secret)
    assert ciphertext != secret

    plaintext = mgr.decrypt_with_private_key(ciphertext)
    assert plaintext == secret


def test_sign_and_verify_data():
    mgr = RSAKeyManager()
    mgr.generate_keys(key_size=2048)

    data = b"integrity-critical payload"
    signature = mgr.sign_data(data)

    assert mgr.verify_signature(data, signature) is True
    assert mgr.verify_signature(b"different payload", signature) is False


def test_save_and_load_keys_round_trip(tmp_path):
    private_path = tmp_path / "private_key.pem"
    public_path = tmp_path / "public_key.pem"

    mgr = RSAKeyManager(str(private_path), str(public_path))
    mgr.generate_keys(key_size=2048)
    mgr.save_keys()

    assert private_path.exists()
    assert public_path.exists()

    reloaded = RSAKeyManager(str(private_path), str(public_path))
    reloaded.load_keys()

    # A value encrypted with the original public key must decrypt correctly
    # with the reloaded private key.
    secret = b"round trip check"
    ciphertext = mgr.encrypt_with_public_key(secret)
    assert reloaded.decrypt_with_private_key(ciphertext) == secret


def test_two_keypairs_are_not_interchangeable():
    alice = RSAKeyManager()
    alice.generate_keys(key_size=2048)

    bob = RSAKeyManager()
    bob.generate_keys(key_size=2048)

    ciphertext_for_alice = alice.encrypt_with_public_key(b"only for alice")

    try:
        bob.decrypt_with_private_key(ciphertext_for_alice)
        assert False, "Bob's private key should not decrypt Alice's ciphertext"
    except Exception:
        pass
