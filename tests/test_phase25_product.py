"""Installed product boundaries, compatibility and explicit verification scope."""

import io
import json
import os
import sys
from importlib.resources import files

import pytest

from yaradec.cli import main
from yaradec.product import diagnostics
from yaradec.sdk import API_VERSION, capabilities, identify


def test_offline_diagnostics_do_not_probe_network(monkeypatch):
    import socket

    def fail(*args, **kwargs):
        raise AssertionError("diagnostic contacted network")

    monkeypatch.setattr(socket, "socket", fail)
    report = diagnostics()
    assert report["network_used"] is False
    assert report["native_verification"] == "NOT_AUTHORIZED_BY_DIAGNOSTIC"
    assert report["model"] == "OPTIONAL_NOT_LOADED"


def test_installed_demo_and_discovery(tmp_path, capsys):
    folder = tmp_path / "demo"
    assert main(["demo", "--output-dir", str(folder)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["verification"] == "NOT_RUN"
    report = identify(io.BytesIO((folder / "demo.yarc").read_bytes()))
    assert report is not None
    assert (folder / "demo.yar").exists()
    assert main(["demo", "--output-dir", str(folder)]) == 1


def test_one_step_decompile_emits_source_and_refuses_overwrite(tmp_path, capsys):
    compiled = files("yaradec.data").joinpath("demo.yarc")

    assert main(["decompile", str(compiled)]) == 0
    captured = capsys.readouterr()
    assert "rule Literal_Modifiers" in captured.out
    assert captured.err == ""

    output = tmp_path / "recovered.yar"
    assert main(["decompile", str(compiled), "--output", str(output)]) == 0
    original = output.read_bytes()
    assert b"rule Numeric_Reads" in original
    assert main(["decompile", str(compiled), "--output", str(output)]) == 2
    assert output.read_bytes() == original


def test_one_step_decompile_fails_closed_on_invalid_input(tmp_path, capsys):
    invalid = tmp_path / "not-yara.bin"
    invalid.write_bytes(b"not a compiled ruleset")
    output = tmp_path / "must-not-exist.yar"

    assert main(["decompile", str(invalid), "--output", str(output)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "decompilation failed" in captured.err
    assert not output.exists()


def test_one_step_decompile_preserves_namespace_bundle(tmp_path, capsys):
    bundle = tmp_path / "recovered"
    compiled = "tests/fixtures/production_namespaced.yarc"

    assert main(["decompile", compiled, "--bundle", str(bundle)]) == 0
    manifest = json.loads((bundle / "manifest.json").read_text())
    assert {item["namespace"] for item in manifest} == {"alpha", "beta"}
    assert all((bundle / item["file"]).is_file() for item in manifest)
    assert main(["decompile", compiled, "--bundle", str(bundle)]) == 2
    assert "destination already exists" in capsys.readouterr().err


def test_capabilities_keep_claims_separate():
    obj = capabilities()
    assert API_VERSION == 1
    assert obj["verify"]["source_rendering"] == "NOT_VERIFIED"
    assert obj["models"]["incremental_value"] == 0
    assert obj["core"]["formats"][1]["status"] == "EXPERIMENTAL_PARTIAL"


def test_existing_parser_commands_remain_available():
    from yaradec.cli import _parser

    parser = _parser()
    for argv in (
        ["recover", "x"],
        ["inspect", "x"],
        ["legacy-recover", "x", "--output-dir", "y"],
        ["analyze", "x"],
        ["compare-artifacts", "x", "y"],
        ["doctor"],
    ):
        assert callable(parser.parse_args(argv).func)


def test_missing_optional_crypto_is_clear(monkeypatch, capsys):
    import yaradec.product as product

    monkeypatch.setattr(product.importlib.util, "find_spec", lambda name: None)
    assert main(["crypto", "inspect", "file"]) == 2
    assert "optional" in capsys.readouterr().err


def test_existing_http_sdk_remains_usable(monkeypatch):
    from yaradec.sdk import Job, Result, YaraDecClient

    assert Job("job", "queued", "artifact").artifact_id == "artifact"
    result = Result(
        {
            "recoveries": [
                {"status": "RECONSTRUCTED", "sources": {"default": "rule demo { condition: true }"}}
            ]
        }
    )
    assert result.recovered_source == "rule demo { condition: true }"
    client = YaraDecClient("https://example.invalid", "test-only", retries=0)
    calls = []
    job_id = "00000000-0000-0000-0000-000000000001"

    def request(method, path, *args, **kwargs):
        calls.append((method, path))
        return {"id": job_id, "status": "queued", "artifact_id": "artifact"}

    monkeypatch.setattr(client, "_request", request)
    assert client.status(job_id) == Job(job_id, "queued", "artifact")
    assert calls == [("GET", "/v1/analyses/" + job_id)]


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS libproc accounting")
def test_macos_resident_memory_read():
    from yaradec.production.resources import resident_bytes

    assert resident_bytes(os.getpid()) > 0


@pytest.mark.parametrize("monitor", ["denied", "over_limit"])
def test_macos_memory_monitor_fails_closed(tmp_path, monkeypatch, monitor):
    from yaradec.production import runner

    fixture = tmp_path / "demo"
    assert main(["demo", "--output-dir", str(fixture)]) == 0
    monkeypatch.setattr(runner.sys, "platform", "darwin")

    def memory(pid):
        if monitor == "denied":
            raise PermissionError("accounting unavailable")
        return 2**60

    monkeypatch.setattr(runner, "resident_bytes", memory)
    result = runner.analyze_file(fixture / "demo.yarc", tmp_path / "store", resume=False)
    expected = "WORKER_FAILED" if monitor == "denied" else "RESOURCE_LIMIT_EXCEEDED"
    assert result["status"] == expected
    assert not list((tmp_path / "store/results").glob("*"))
