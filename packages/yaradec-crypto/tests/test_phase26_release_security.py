"""Authenticated output remains unpublished on interruption and filesystem failures."""

import errno

import pytest
from test_crypto import aead_envelope
from yaradec_crypto.cli import main, write_private


@pytest.mark.parametrize(
    "error, status",
    [
        (errno.ENOSPC, "STORAGE_FULL"),
        (errno.EACCES, "PERMISSION_DENIED"),
        (errno.EDQUOT, "STORAGE_FULL"),
        (errno.EPERM, "PERMISSION_DENIED"),
        (errno.EROFS, "READ_ONLY_STORAGE"),
        (errno.ENOENT, "PATH_NOT_FOUND"),
    ],
)
def test_authenticated_cli_publication_failure(tmp_path, monkeypatch, capsys, error, status):
    envelope = tmp_path / "envelope.json"
    envelope.write_bytes(aead_envelope("A128GCM", bytes(16), b"PRIVATE-SENTINEL"))
    key = tmp_path / "key"
    key.write_bytes(bytes(16))
    key.chmod(0o600)

    def fail(*args, **kwargs):
        raise OSError(error, "PRIVATE-SENTINEL")

    monkeypatch.setattr("os.link", fail)
    assert (
        main(
            [
                "decrypt",
                str(envelope),
                "--key-file",
                str(key),
                "--authorize",
                "--output",
                str(tmp_path / "plain"),
            ]
        )
        == 2
    )
    out = capsys.readouterr()
    assert status in out.out
    assert "PRIVATE-SENTINEL" not in out.out + out.err
    assert not (tmp_path / "plain").exists()
    assert not list(tmp_path.glob(".yaradec-output-*"))


def test_interrupted_publication_leaves_no_plaintext(tmp_path, monkeypatch):
    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt()

    monkeypatch.setattr("os.link", interrupt)
    with pytest.raises(KeyboardInterrupt):
        write_private(tmp_path / "plain", b"PRIVATE-SENTINEL")
    assert not list(tmp_path.iterdir())
