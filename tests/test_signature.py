"""
Unit tests for cryptbox.signature.DigitalSignature and SignatureVerifier.
"""

import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptbox.key_manager import RSAKeyManager
from cryptbox.signature import DigitalSignature, SignatureVerifier


def _make_signer():
    mgr = RSAKeyManager()
    mgr.generate_keys(key_size=2048)
    return mgr, DigitalSignature(mgr)


def test_sign_and_verify_data():
    _, signer = _make_signer()
    data = b"payload to sign"

    signature = signer.sign_data(data)
    assert signer.verify_data(data, signature) is True


def test_verify_rejects_tampered_data():
    _, signer = _make_signer()
    signature = signer.sign_data(b"original")

    assert signer.verify_data(b"tampered", signature) is False


def test_sign_file_writes_sig_file_and_verifies(tmp_path):
    _, signer = _make_signer()
    doc = tmp_path / "document.txt"
    doc.write_text("This is an important document.")

    signer.sign_file(str(doc))
    sig_path = tmp_path / "document.txt.sig"

    assert sig_path.exists()
    assert signer.verify_file(str(doc)) is True


def test_verify_file_detects_post_signature_edits(tmp_path):
    _, signer = _make_signer()
    doc = tmp_path / "document.txt"
    doc.write_text("Original content")
    signer.sign_file(str(doc))

    doc.write_text("Edited after signing")

    assert signer.verify_file(str(doc)) is False


def test_verify_file_missing_signature_returns_false(tmp_path):
    _, signer = _make_signer()
    doc = tmp_path / "unsigned.txt"
    doc.write_text("never signed")

    assert signer.verify_file(str(doc)) is False


def test_external_signature_verifier_uses_public_key_only(tmp_path):
    key_mgr, signer = _make_signer()
    doc = tmp_path / "shared.txt"
    doc.write_text("Shared with a collaborator")
    signature_b64 = signer.sign_data(doc.read_bytes())

    # A third party only has the public key, not the RSAKeyManager instance.
    verifier = SignatureVerifier(key_mgr.export_public_key())
    assert verifier.verify_data(doc.read_bytes(), signature_b64) is True
    assert verifier.verify_data(b"different bytes", signature_b64) is False
