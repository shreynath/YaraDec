"""Release tampering and existing HTTP/local SDK contracts, without external services."""

import hashlib
import io
import json
import stat
import zipfile

import pytest
from scripts.verify_release import extract, verify

from yaradec.sdk import Job, Result, YaraDecClient, analyze, capabilities, identify


def archive(path, name="demo.txt", body=b"benign", expected=None, mode=0o100644):
    with zipfile.ZipFile(path, "w") as z:
        i = zipfile.ZipInfo(name)
        i.external_attr = mode << 16
        z.writestr(i, body)
        z.writestr(
            "manifest.json",
            json.dumps(
                {
                    "schema": "yaradec.release-manifest/v1",
                    "files": {name: expected or hashlib.sha256(body).hexdigest()},
                }
            ),
        )
    return path


@pytest.mark.parametrize(
    "name", ["../escape", "/absolute", "a/../../escape", "a\\escape", "C:/escape", "./alias"]
)
def test_unsafe_archive_never_extracts(tmp_path, name):
    path = archive(tmp_path / "bad.zip", name)
    with pytest.raises(ValueError):
        extract(path, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_symlink_entry_rejected(tmp_path):
    path = archive(tmp_path / "bad.zip", mode=stat.S_IFLNK | 0o777)
    with pytest.raises(ValueError, match="UNSAFE_ARCHIVE_ENTRY"):
        verify(path)


def test_corrupted_manifest_rejected(tmp_path):
    path = archive(tmp_path / "bad.zip", expected="0" * 64)
    with pytest.raises(ValueError, match="MEMBER_HASH_MISMATCH"):
        verify(path)


def test_archive_hash_pin_and_no_overwrite(tmp_path):
    path = archive(tmp_path / "good.zip")
    with pytest.raises(ValueError, match="ARCHIVE_HASH_MISMATCH"):
        extract(path, tmp_path / "out", "0" * 64)
    assert not (tmp_path / "out").exists()
    expected = hashlib.sha256(path.read_bytes()).hexdigest()
    assert extract(path, tmp_path / "out", expected)["authenticity"] == "PINNED_HASH"
    with pytest.raises(FileExistsError):
        extract(path, tmp_path / "out", expected)
    assert (tmp_path / "out/demo.txt").read_bytes() == b"benign"


def test_duplicate_manifest_keys_rejected(tmp_path):
    path = tmp_path / "bad.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("manifest.json", '{"files":{},"files":{}}')
    with pytest.raises(ValueError, match="DUPLICATE_JSON_KEY"):
        verify(path)


def test_case_collision_rejected(tmp_path):
    path = archive(tmp_path / "bad.zip")
    with zipfile.ZipFile(path, "a") as z:
        z.writestr("DEMO.txt", b"different")
    with pytest.raises(ValueError, match="UNSAFE_ARCHIVE_ENTRY"):
        verify(path)


def test_archive_expansion_budget(tmp_path, monkeypatch):
    import scripts.verify_release as release

    path = archive(tmp_path / "large.zip", body=b"a" * 1024)
    monkeypatch.setattr(release, "MAX_EXPANDED", 512)
    with pytest.raises(ValueError, match="ARCHIVE_EXPANSION_LIMIT"):
        verify(path)


def test_existing_http_contracts(tmp_path, monkeypatch):
    calls = []
    ident = "00000000-0000-0000-0000-000000000001"
    recovery = {
        "artifact_id": ident,
        "status": "RECONSTRUCTED",
        "sources": {"default": "rule benign { condition: true }"},
        "compilation_manifest": {},
    }

    def response(request, **kwargs):
        calls.append(request)
        assert request.headers["Authorization"] == "Bearer TEST-ONLY"
        assert kwargs["context"] is not None and kwargs["timeout"] == 7
        if request.full_url.endswith("/results"):
            result = {"recoveries": [recovery]}
        elif request.full_url.endswith("/source"):
            result = {"sources": recovery["sources"]}
        else:
            result = {"id": ident, "status": "COMPLETED", "artifact_id": ident}
        return io.BytesIO(json.dumps(result).encode())

    monkeypatch.setattr("urllib.request.urlopen", response)
    client = YaraDecClient("https://example.invalid/", "TEST-ONLY", timeout=7, retries=0)
    artifact = tmp_path / "benign.yarc"
    artifact.write_bytes(b"benign control")
    assert client.upload(artifact) == ident
    assert client.analyze(ident) == Job(ident, "COMPLETED", ident)
    assert client.status(ident).status == "COMPLETED"
    result = client.result(ident)
    assert isinstance(result, Result) and result.recovered_source == recovery["sources"]["default"]
    assert result.source_bundles[0]["artifact_id"] == ident
    assert client.source(ident)["sources"] == recovery["sources"]
    client.delete(ident)
    assert [(r.method, r.full_url.removeprefix("https://example.invalid")) for r in calls] == [
        ("POST", "/v1/artifacts"),
        ("POST", "/v1/analyses"),
        ("GET", "/v1/analyses/" + ident),
        ("GET", "/v1/analyses/" + ident + "/results"),
        ("GET", "/v1/analyses/" + ident + "/source"),
        ("DELETE", "/v1/artifacts/" + ident),
    ]
    assert json.loads(calls[1].data)["verify"] == "none"
    assert calls[1].headers["Idempotency-key"]


def test_local_helpers_and_invalid_path(tmp_path):
    from importlib.resources import files

    data = files("yaradec.data").joinpath("demo.yarc").read_bytes()
    assert identify(io.BytesIO(data)).candidates
    assert capabilities()["models"]["default"] == "DISABLED"
    assert analyze(tmp_path / "missing", tmp_path / "out")["status"] == "INPUT_REJECTED"


@pytest.mark.parametrize("data", [b"YARA", b"YARA\xff" + bytes(100), b"not yara"])
def test_invalid_or_unsupported_headers_do_not_recover(data):
    report = identify(io.BytesIO(data))
    assert not any(c.status == "SUPPORTED_COMPILED_YARA" for c in report.candidates)


def test_signature_and_extraction_use_same_snapshot(tmp_path, monkeypatch, capsys):
    import sys

    from scripts.verify_release import main

    original = archive(tmp_path / "release.zip")
    expected = original.read_bytes()
    signature_inputs = []

    def signature_check(argv, **kwargs):
        staged = argv[argv.index("-in") + 1]
        signature_inputs.append(staged)
        assert staged != str(original)
        assert __import__("pathlib").Path(staged).read_bytes() == expected
        original.write_bytes(b"changed during signature check")

    monkeypatch.setattr("subprocess.run", signature_check)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "verify_release",
            str(original),
            "--signature",
            str(tmp_path / "test.sig"),
            "--trusted-public-key",
            str(tmp_path / "test.pub"),
            "--extract",
            str(tmp_path / "out"),
        ],
    )
    main()
    assert signature_inputs
    assert (tmp_path / "out/demo.txt").read_bytes() == b"benign"
    assert json.loads(capsys.readouterr().out)["authenticity"] == "EXPLICIT_TRUSTED_SIGNATURE"
