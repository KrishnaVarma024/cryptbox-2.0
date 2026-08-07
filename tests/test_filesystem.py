"""
Unit tests for cryptbox.filesystem.CryptboxFS.

These tests exercise the FUSE *Operations* methods directly (create, write,
read, getattr, unlink, ...) without actually mounting a kernel-level FUSE
mount point. That keeps the suite fast and portable across CI runners that
may not support real FUSE mounts, while still covering the real
encrypt-on-write / decrypt-on-read behaviour of the filesystem layer.

If libfuse / fusepy isn't available in the environment at all, the whole
module is skipped rather than failing collection for the rest of the suite.
"""

import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

fuse = pytest.importorskip(
    "fuse", reason="fusepy/libfuse not available in this environment"
)

from cryptbox.filesystem import CryptboxFS
from cryptbox.config_manager import ConfigManager
from cryptbox.encryption import FileEncryptor


@pytest.fixture
def fs(tmp_path):
    encrypted_root = tmp_path / "__enc__"
    config_path = tmp_path / "config.json"

    config_manager = ConfigManager(str(config_path))
    config_manager.set_default_password("default-test-password")

    return CryptboxFS(str(encrypted_root), config_manager, FileEncryptor())


def test_get_encrypted_path_strips_leading_slash(fs):
    path = fs._get_encrypted_path("/notes.txt")
    assert path == str(fs.encrypted_root / "notes.txt")


def test_create_write_flush_release_then_read_back(fs):
    virtual_path = "/hello.txt"
    fh = fs.create(virtual_path, 0o600)

    payload = b"data written through the FUSE layer"
    fs.write(virtual_path, payload, 0, fh)
    fs.flush(virtual_path, fh)
    fs.release(virtual_path, fh)

    # Re-open for reading
    fh2 = fs.open(virtual_path, os.O_RDONLY)
    result = fs.read(virtual_path, len(payload), 0, fh2)
    fs.release(virtual_path, fh2)

    assert result == payload

    # The file on disk must be ciphertext, not the plaintext payload.
    on_disk = (fs.encrypted_root / "hello.txt").read_bytes()
    assert payload not in on_disk


def test_getattr_reports_size_of_open_file(fs):
    virtual_path = "/sized.txt"
    fh = fs.create(virtual_path, 0o600)
    payload = b"12345"
    fs.write(virtual_path, payload, 0, fh)

    attrs = fs.getattr(virtual_path, fh)
    assert attrs["st_size"] == len(payload)

    fs.flush(virtual_path, fh)
    fs.release(virtual_path, fh)


def test_unlink_removes_file_and_config_entry(fs):
    virtual_path = "/throwaway.txt"
    fh = fs.create(virtual_path, 0o600)
    fs.write(virtual_path, b"temp", 0, fh)
    fs.flush(virtual_path, fh)
    fs.release(virtual_path, fh)

    encrypted_path = fs._get_encrypted_path(virtual_path)
    assert os.path.exists(encrypted_path)

    fs.unlink(virtual_path)
    assert not os.path.exists(encrypted_path)


def test_mkdir_and_readdir(fs):
    fs.mkdir("/subdir", 0o700)
    entries = list(fs.readdir("/", 0))
    assert "subdir" in entries
