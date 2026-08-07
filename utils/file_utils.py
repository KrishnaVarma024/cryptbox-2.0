"""
Cryptbox 2.0 - File Utilities

Small, dependency-free helper functions for working with files/paths.
Kept separate from crypto_utils.py so that non-cryptographic helpers don't
get mixed in with security-sensitive code.
"""

import os
from pathlib import Path
from typing import Union


def ensure_dir(path: Union[str, Path]) -> Path:
    """
    Ensure a directory exists (creating parents as needed) and return it as a Path.

    Args:
        path: Directory path to create

    Returns:
        The directory as a pathlib.Path
    """
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    return p


def human_readable_size(num_bytes: float) -> str:
    """
    Format a byte count as a human-readable string (e.g. 1536 -> "1.50 KB").

    Args:
        num_bytes: Size in bytes

    Returns:
        Human-readable size string
    """
    size = float(num_bytes)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if size < 1024 or unit == "TB":
            return f"{size:.2f} {unit}" if unit != "B" else f"{int(size)} {unit}"
        size /= 1024
    return f"{size:.2f} TB"


def safe_join(base: Union[str, Path], *parts: str) -> str:
    """
    Join path components under `base`, raising if the result would escape it.

    Prevents path-traversal (e.g. "../../etc/passwd") when building encrypted
    storage paths from user-supplied filenames.

    Args:
        base: Base directory that the result must stay within
        parts: Path components to join onto base

    Returns:
        The resolved, validated path as a string

    Raises:
        ValueError: If the resolved path escapes `base`
    """
    base_resolved = Path(base).resolve()
    candidate = (base_resolved / Path(*parts)).resolve()

    if base_resolved not in candidate.parents and candidate != base_resolved:
        raise ValueError(f"Path traversal detected: {candidate} is outside {base_resolved}")

    return str(candidate)


def file_extension(filename: str) -> str:
    """
    Return the lowercase file extension (without the dot), or "" if none.

    Args:
        filename: File name or path

    Returns:
        Lowercase extension string
    """
    return Path(filename).suffix.lstrip(".").lower()


# Example usage
if __name__ == "__main__":
    print("=== Cryptbox 2.0 - File Utilities Demo ===\n")

    print("1. human_readable_size:")
    for n in [512, 2048, 5 * 1024 * 1024, 3 * 1024 * 1024 * 1024]:
        print(f"   {n} bytes -> {human_readable_size(n)}")

    print("\n2. file_extension:")
    for name in ["report.PDF", "archive.tar.gz", "noextension"]:
        print(f"   {name} -> '{file_extension(name)}'")

    print("\n3. safe_join:")
    tmp_base = "/tmp/cryptbox_file_utils_demo"
    ensure_dir(tmp_base)
    print(f"   {safe_join(tmp_base, 'notes.txt')}")
    try:
        safe_join(tmp_base, "..", "..", "etc", "passwd")
        print("   should have raised ValueError!")
    except ValueError as e:
        print(f"   correctly rejected traversal: {e}")

    print("\nAll file utilities working correctly.")
