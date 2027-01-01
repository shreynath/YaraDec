"""One bounded train/audit/verified-backup cycle; no automatic deployment promotion."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import TextIO

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.compare_scratch_runs import read_audit, read_run, validation_preservation_union  # noqa: E402


def run(command: list[str], *, allowed: tuple[int, ...] = (0,)) -> None:
    result = subprocess.run(
        command,
        cwd=ROOT,
        env={
            **os.environ,
            "HF_HUB_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
        },
    )
    if result.returncode not in allowed:
        raise subprocess.CalledProcessError(result.returncode, command)


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def wait_for_archived_checkpoints(output: Path, names: list[str], repo: str, tag: str) -> None:
    """Wait for independently running uploads, then verify their completion receipts."""
    if not names:
        return
    if any(re.fullmatch(r"epoch-\d{4}", name) is None for name in names):
        raise ValueError("pending checkpoint names must have the form epoch-0001")
    paths = [output / "checkpoints" / name for name in names]
    deadline = time.monotonic() + 3600
    while remaining := [path.name for path in paths if path.exists()]:
        if time.monotonic() >= deadline:
            raise TimeoutError(
                "pending uploads did not finish within one hour; local files retained"
            )
        print(
            json.dumps({"event": "awaiting_verified_backups", "checkpoints": remaining}), flush=True
        )
        time.sleep(30)
    manifest = ROOT / "artifacts/github" / f"{tag}.jsonl"
    records = [json.loads(line) for line in manifest.read_text().splitlines()]
    release = json.loads(
        subprocess.check_output(
            ["gh", "release", "view", tag, "--repo", repo, "--json", "assets"],
            cwd=ROOT,
        )
    )
    assets = {asset["name"]: asset for asset in release["assets"]}
    for path in paths:
        matches = [row for row in records if row["source"] == str(path.relative_to(ROOT))]
        if len(matches) != 1:
            raise ValueError(f"missing or ambiguous backup receipt for {path.name}")
        row = matches[0]
        for item in [row, *row.get("parts", [])]:
            remote = assets.get(item["asset"], {})
            if (
                remote.get("size") != item["bytes"]
                or remote.get("digest") != f"sha256:{item['sha256']}"
            ):
                raise ValueError(f"pending backup failed remote verification: {path.name}")


def acquire_cycle_lock(lock: TextIO, *, timeout_seconds: float = 0) -> None:
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    "another training cycle is active; local files retained"
                ) from None
            print(json.dumps({"event": "awaiting_cycle_lock"}), flush=True)
            time.sleep(min(30, remaining))


def select_verified_candidate(candidates: list[dict], regression_floor: int) -> dict:
    if not candidates:
        raise ValueError("no verified validation candidates")
    eligible = [
        c
        for c in candidates
        if c["regression_accepted"] >= regression_floor and c.get("lost_validation_count", 0) == 0
    ]
    if eligible:
        return max(
            eligible,
            key=lambda c: (
                c["structural_accepted"],
                c["regression_accepted"],
                -c["validation_loss"],
                c["epoch"],
            ),
        )
    return max(
        candidates,
        key=lambda c: (
            c["regression_accepted"],
            -c.get("lost_validation_count", 0),
            c["structural_accepted"],
            -c["validation_loss"],
            c["epoch"],
        ),
    )


def checkpoint_storage_estimate(checkpoint: Path) -> int:
    present = sum(p.stat().st_size for p in checkpoint.iterdir() if p.is_file())
    # A weights-only restore still produces two AdamW moment arrays when trained.
    with_optimizer = 3 * (checkpoint / "model.safetensors").stat().st_size + 1024**2
    return max(present, with_optimizer)


def verified_validation_count(
    report: dict,
    config_path: Path,
    weights: Path,
    dataset: Path,
    spec: Path | None,
) -> int:
    metrics = report.get("validation", {})
    if not (
        report.get("complete") is True
        and report.get("source_exposed_to_inference") is False
        and report.get("validation_only") is True
        and report.get("beam_width") == 8
        and report.get("schema") == "yaradec.scratch-checkpoint-probe/v1"
        and "test" not in report
        and report.get("config_sha256") == sha256(config_path)
        and report.get("weights_sha256") == sha256(weights)
        and report.get("dataset_sha256") == sha256(dataset)
        and report.get("evaluation_spec_sha256") == (sha256(spec) if spec else None)
        and type(metrics.get("total")) is int
        and metrics["total"] > 0
        and type(metrics.get("accepted")) is int
        and 0 <= metrics["accepted"] <= metrics["total"]
    ):
        raise ValueError("invalid or mismatched validation selection report")
    return metrics["accepted"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--resume", type=Path)
    parser.add_argument("--resume-weights-only", action="store_true")
    parser.add_argument("--initialize-target-lexemes", action="store_true")
    parser.add_argument("--retokenize-input", action="store_true")
    parser.add_argument("--completed-run", action="store_true")
    parser.add_argument("--wait-for-archived-checkpoints", nargs="+", default=[])
    parser.add_argument("--release-tag", required=True, help="an existing research backup release")
    parser.add_argument("--repo", default="shreynath/YaraDec")
    parser.add_argument("--challenge-corpus", type=Path)
    parser.add_argument("--evaluation-spec", type=Path, action="append", default=[])
    parser.add_argument("--selection-regression-spec", type=Path)
    parser.add_argument("--minimum-regression-validation", type=int, default=0)
    parser.add_argument("--preservation-baseline", type=Path)
    parser.add_argument(
        "--additional-preservation-baseline", type=Path, action="append", default=[]
    )
    parser.add_argument("--minimum-free-gib", type=float, default=12)
    parser.add_argument(
        "--publish-reports", action="store_true", help="commit and push review records"
    )
    args = parser.parse_args()
    config_path = args.config.resolve()
    config = json.loads(config_path.read_text())
    output = (ROOT / config["output_directory"]).resolve()
    if not output.is_relative_to(ROOT / "build/models") or output == ROOT / "build/models":
        raise ValueError("run output must be a child of build/models")
    if not args.completed_run and args.resume is None:
        parser.error("--resume is required unless --completed-run is used")
    if args.wait_for_archived_checkpoints and not args.completed_run:
        parser.error("waiting for other uploads is only supported with --completed-run")
    if args.minimum_free_gib < 8:
        parser.error("reserve at least 8 GiB of free disk space")
    if args.minimum_regression_validation and not args.selection_regression_spec:
        parser.error("a regression validation floor requires --selection-regression-spec")
    if args.preservation_baseline and not (
        args.selection_regression_spec and args.challenge_corpus and args.evaluation_spec
    ):
        parser.error("case preservation requires regression selection and all three final audits")
    if args.additional_preservation_baseline and not args.preservation_baseline:
        parser.error("additional preservation baselines require a primary baseline")
    baseline_paths = (
        [args.preservation_baseline, *args.additional_preservation_baseline]
        if args.preservation_baseline
        else []
    )
    baselines = [read_run(path) for path in baseline_paths]
    (ROOT / "build").mkdir(exist_ok=True)
    with (ROOT / "build/.scratch-training-cycle.lock").open("w") as lock:
        # A completed trainer can finish while a different run is uploading.
        # Queue its finalization without overlapping audits or backup writers.
        acquire_cycle_lock(lock, timeout_seconds=3600 if args.completed_run else 0)
        run(["gh", "release", "view", args.release_tag, "--repo", args.repo, "--json", "tagName"])
        wait_for_archived_checkpoints(
            output, args.wait_for_archived_checkpoints, args.repo, args.release_tag
        )
        if not args.completed_run:
            assert args.resume is not None
            state = json.loads((args.resume / "state.json").read_text())
            epochs = int(config["training"]["epochs"]) - int(state["epoch"])
            if not 1 <= epochs <= 5:
                raise ValueError("each cycle must contain one to five additional epochs")
            checkpoint_bytes = checkpoint_storage_estimate(args.resume)
            required = args.minimum_free_gib * 1024**3 + checkpoint_bytes * (epochs + 2)
            if shutil.disk_usage(ROOT).free < required:
                raise ValueError("insufficient storage reserve; finish backup before training")
            if (output / "run.json").exists():
                raise FileExistsError("use a new output directory for each training cycle")
            run(
                [
                    sys.executable,
                    "scripts/train_scratch_raw_to_yara.py",
                    "--config",
                    str(config_path),
                    "--resume",
                    str(args.resume),
                    *(["--resume-weights-only"] if args.resume_weights_only else []),
                    *(["--initialize-target-lexemes"] if args.initialize_target_lexemes else []),
                    *(["--retokenize-input"] if args.retokenize_input else []),
                ]
            )
        events = [json.loads(line) for line in (output / "training.jsonl").read_text().splitlines()]
        if not events or events[-1].get("event") != "complete":
            raise ValueError("only completed training runs can be finalized")
        manifest = json.loads((output / "run.json").read_text())
        if manifest["config_sha256"] != sha256(config_path):
            raise ValueError("configuration changed since training")
        epochs_with_metrics = [
            e for e in events if e.get("event") == "epoch" and "generation_validation" in e
        ]
        chosen = max(
            epochs_with_metrics,
            key=lambda e: (
                e["generation_validation"]["exact"],
                -e["validation_loss"],
                e["epoch"],
            ),
        )
        selection_files: list[Path] = []
        if args.selection_regression_spec:
            spec_path = args.selection_regression_spec.resolve()
            spec = json.loads(spec_path.read_text())
            if spec.get("schema") != "yaradec.scratch-evaluation/v1":
                raise ValueError("unsupported selection regression specification")
            candidates = []
            for event in epochs_with_metrics:
                epoch = event["epoch"]
                candidate = output / "checkpoints" / f"epoch-{epoch:04d}"
                counts = {}
                preservation = {}
                for name, extra, dataset, evaluation_spec in [
                    ("structural", [], ROOT / config["dataset"], None),
                    (
                        "regression",
                        ["--evaluation-spec", str(spec_path)],
                        ROOT / spec["dataset"],
                        spec_path,
                    ),
                ]:
                    path = output / f"epoch-{epoch:04d}-{name}-selection.json"
                    if not path.exists():
                        run(
                            [
                                sys.executable,
                                "scripts/audit_scratch_checkpoint.py",
                                "--config",
                                str(config_path),
                                "--checkpoint",
                                str(candidate),
                                "--output",
                                str(path),
                                "--validation-only",
                                *extra,
                            ],
                            allowed=(0, 2),
                        )
                    report = json.loads(path.read_text())
                    counts[name] = verified_validation_count(
                        report,
                        config_path,
                        candidate / "model.safetensors",
                        dataset,
                        evaluation_spec,
                    )
                    if name == "regression" and not (
                        0 <= args.minimum_regression_validation <= report["validation"]["total"]
                    ):
                        raise ValueError("regression floor exceeds validation size")
                    if baselines:
                        preservation[name] = validation_preservation_union(
                            [baseline[name] for baseline in baselines], read_audit(path)
                        )
                    selection_files.extend([path, path.with_suffix(".events.jsonl")])
                candidates.append(
                    {
                        "epoch": epoch,
                        "structural_accepted": counts["structural"],
                        "regression_accepted": counts["regression"],
                        "validation_loss": event["validation_loss"],
                        **(
                            {
                                "validation_preservation": preservation,
                                "lost_validation_count": sum(
                                    len(v["lost"]) for v in preservation.values()
                                ),
                            }
                            if baselines
                            else {}
                        ),
                    }
                )
            winner = select_verified_candidate(candidates, args.minimum_regression_validation)
            chosen = next(
                event for event in epochs_with_metrics if event["epoch"] == winner["epoch"]
            )
            selection_path = output / "checkpoint-selection.json"
            selection_path.write_text(
                json.dumps(
                    {
                        "schema": "yaradec.verified-validation-selection/v1",
                        "test_used_for_selection": False,
                        "minimum_regression_validation": args.minimum_regression_validation,
                        "regression_floor_met": winner["regression_accepted"]
                        >= args.minimum_regression_validation,
                        **(
                            {
                                "preservation_baseline": str(args.preservation_baseline),
                                "additional_preservation_baselines": [
                                    str(p) for p in args.additional_preservation_baseline
                                ],
                                "validation_preservation_met": winner["lost_validation_count"] == 0,
                            }
                            if baselines
                            else {}
                        ),
                        "selected_epoch": winner["epoch"],
                        "candidates": candidates,
                    },
                    indent=2,
                )
                + "\n"
            )
            selection_files.append(selection_path)
        checkpoint = output / "checkpoints" / f"epoch-{chosen['epoch']:04d}"
        weights = checkpoint / "model.safetensors"
        if not weights.is_file():
            raise FileNotFoundError("selected checkpoint must be restored before finalization")
        audit_command = [
            sys.executable,
            "scripts/audit_scratch_checkpoint.py",
            "--config",
            str(config_path),
            "--checkpoint",
            str(checkpoint),
        ]
        audits = [(output / f"epoch-{chosen['epoch']:04d}-beam8-audit.json", [])]
        if args.challenge_corpus:
            audits.append(
                (output / "composition-probe.json", ["--corpus", str(args.challenge_corpus)])
            )
        for spec_path in args.evaluation_spec:
            spec = json.loads(spec_path.read_text())
            name = str(spec.get("name", ""))
            if re.fullmatch(r"[a-zA-Z0-9_-]+", name) is None:
                raise ValueError("evaluation name must be a safe filename component")
            audits.append((output / f"{name}-audit.json", ["--evaluation-spec", str(spec_path)]))
        if len({path for path, _ in audits}) != len(audits):
            raise ValueError("evaluation output names must be unique")
        for path, extra in audits:
            if not path.exists():
                run([*audit_command, "--output", str(path), *extra], allowed=(0, 2))
            report = json.loads(path.read_text())
            if not (
                report.get("complete") is True
                and report.get("config_sha256") == sha256(config_path)
                and report.get("weights_sha256") == sha256(weights)
            ):
                raise ValueError(f"audit is incomplete or mismatched: {path}")
            if extra and extra[0] == "--evaluation-spec":
                if report.get("evaluation_spec_sha256") != sha256(Path(extra[1])):
                    raise ValueError(f"evaluation specification changed: {path}")
        review = ROOT / "artifacts/training" / output.name
        review.mkdir(parents=True, exist_ok=True)
        for path in [
            output / "run.json",
            output / "training.jsonl",
            *[p for p, _ in audits],
            *[p.with_suffix(".events.jsonl") for p, _ in audits],
            *selection_files,
        ]:
            shutil.copy2(path, review / path.name)
        for index, baseline_path in enumerate(baseline_paths):
            comparison_name = (
                "baseline-comparison.json"
                if index == 0
                else f"baseline-comparison-{index + 1}.json"
            )
            run(
                [
                    sys.executable,
                    "scripts/compare_scratch_runs.py",
                    "--baseline",
                    str(baseline_path),
                    "--candidate",
                    str(review),
                    "--output",
                    str(review / comparison_name),
                ]
            )
        run(
            [
                sys.executable,
                "scripts/archive_training_artifacts.py",
                "--repo",
                args.repo,
                "--release-tag",
                args.release_tag,
                "--scope",
                "models",
                "--source",
                str(output),
                "--prune",
            ]
        )
        if args.publish_reports:
            paths = [str(review.relative_to(ROOT)), f"artifacts/github/{args.release_tag}.jsonl"]
            run(["git", "add", "--", *paths])
            changed = subprocess.run(["git", "diff", "--cached", "--quiet", "--", *paths], cwd=ROOT)
            if changed.returncode == 1:
                run(
                    [
                        "git",
                        "commit",
                        "--only",
                        "-m",
                        f"Archive completed {output.name} training cycle",
                        "--",
                        *paths,
                    ]
                )
            elif changed.returncode != 0:
                raise RuntimeError("could not inspect staged review records")
            run(["git", "push"])
        print(
            json.dumps(
                {
                    "event": "cycle_archived",
                    "run": output.name,
                    "selected_epoch": chosen["epoch"],
                    "deployment_qualified": False,
                    "corpora_retained_for_reuse": True,
                }
            ),
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
