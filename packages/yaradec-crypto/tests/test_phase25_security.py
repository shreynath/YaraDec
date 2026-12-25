"""Atomic output publication, secret-input boundaries and expanded interoperability controls."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from test_crypto import aead_envelope, envelope, oaep, pem
from yaradec_crypto.cli import write_private
from yaradec_crypto.core import decrypt


def test_output_is_complete_before_publication(tmp_path, monkeypatch):
    original = os.link
    target = tmp_path / "plain"
    content = b"private sentinel" * 1000

    def check(source, destination, **kwargs):
        assert not target.exists()
        assert Path(source).read_bytes() == content
        assert Path(source).stat().st_mode & 0o777 == 0o600
        assert Path(source).parent.stat().st_mode & 0o777 == 0o700
        return original(source, destination, **kwargs)

    monkeypatch.setattr(os, "link", check)
    write_private(target, content)
    assert target.read_bytes() == content
    assert list(tmp_path.iterdir()) == [target]


def test_failed_flush_publishes_no_plaintext(tmp_path, monkeypatch):
    def fail(fd):
        raise OSError("simulated storage failure")

    monkeypatch.setattr(os, "fsync", fail)
    with pytest.raises(OSError):
        write_private(tmp_path / "plain", b"private sentinel")
    assert list(tmp_path.iterdir()) == []


def test_existing_symlink_is_not_followed(tmp_path):
    other = tmp_path / "existing"
    other.write_bytes(b"keep")
    link = tmp_path / "out"
    link.symlink_to(other)
    with pytest.raises(FileExistsError):
        write_private(link, b"new")
    assert other.read_bytes() == b"keep"


def test_password_requires_a_real_terminal(tmp_path):
    data = tmp_path / "envelope"
    data.write_bytes(aead_envelope("A128GCM", bytes(16)))
    command = [
        sys.executable,
        "-m",
        "yaradec_crypto.cli",
        "decrypt",
        str(data),
        "--authorize",
        "--ask-key-password",
        "--output",
        str(tmp_path / "plain"),
    ]
    result = subprocess.run(command, input="DO-NOT-ECHO\n", text=True, capture_output=True)
    assert result.returncode == 2 and not (tmp_path / "plain").exists()
    assert json.loads(result.stdout)["status"] == "INTERACTIVE_PASSWORD_REQUIRED"
    assert "DO-NOT-ECHO" not in result.stdout + result.stderr


@pytest.mark.parametrize("alg,size", [("A128GCM", 16), ("A256GCM", 32), ("C20P", 32)])
def test_one_mib_authenticated_roundtrip_and_failures(alg, size):
    plain = bytes(range(256)) * 4096
    raw = aead_envelope(alg, bytes(size), plain=plain)
    assert decrypt(raw, key=bytes(size), authorized=True).plaintext == plain
    for bad in (raw[:-1], raw[:30]):
        assert decrypt(bad, key=bytes(size), authorized=True).plaintext is None
    assert decrypt(raw, key=bytes(size - 1), authorized=True).status == "INVALID_KEY_LENGTH"
    assert decrypt(raw, key=b"1" * size, authorized=True).plaintext is None


@pytest.mark.parametrize(
    "bad_key", [b"", b"-----BEGIN PRIVATE KEY-----\nSECRET\n", b"\x30\x82\xff\xff", b"not a key"]
)
def test_malformed_key_never_echoed(bad_key):
    raw = envelope("RSA-OAEP", bytes(256), oaep_hash="SHA256", mgf_hash="SHA384", label=b"")
    result = decrypt(raw, key=bad_key, authorized=True, allow_unauthenticated=True)
    assert result.status == "DECRYPTION_FAILED" and result.plaintext is None


def test_rsa_mixed_hash_and_label():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ct = key.public_key().encrypt(
        b"benign", oaep(hashes.SHA256(), hashes.SHA384(), b"public-label")
    )
    raw = envelope("RSA-OAEP", ct, oaep_hash="SHA256", mgf_hash="SHA384", label=b"public-label")
    assert (
        decrypt(raw, key=pem(key), authorized=True, allow_unauthenticated=True).plaintext
        == b"benign"
    )


@pytest.mark.parametrize("oaep_name", ["SHA256", "SHA384", "SHA512"])
@pytest.mark.parametrize("mgf_name", ["SHA256", "SHA384", "SHA512"])
def test_supported_oaep_hash_matrix(oaep_name, mgf_name):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ct = key.public_key().encrypt(
        b"benign matrix", oaep(getattr(hashes, oaep_name)(), getattr(hashes, mgf_name)(), b"label")
    )
    raw = envelope("RSA-OAEP", ct, oaep_hash=oaep_name, mgf_hash=mgf_name, label=b"label")
    result = decrypt(raw, key=pem(key), authorized=True, allow_unauthenticated=True)
    assert result.plaintext == b"benign matrix" and not result.authenticated
