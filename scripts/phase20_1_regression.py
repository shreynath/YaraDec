"""Run database regressions in an owned UTF-8 PostgreSQL 18 disposable cluster."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/phase20_1"
PG = Path(os.environ.get("YARADEC_PG_BIN", "/opt/homebrew/opt/postgresql@18/bin"))


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    results = {}
    with tempfile.TemporaryDirectory(prefix="yaradec-p20_1-") as directory:
        work = Path(directory)
        data = work / "data"
        log = (OUT / "postgres-startup.log").open("w")

        def run(args: list[str], timeout: int = 60) -> str:
            value = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
            log.write(value.stdout + value.stderr)
            log.flush()
            value.check_returncode()
            return value.stdout

        version = run([str(PG / "postgres"), "--version"]).strip()
        assert " 18." in version, version
        run(
            [
                str(PG / "initdb"),
                "-D",
                str(data),
                "--encoding=UTF8",
                "--locale=C",
                "--username=yaradec_test",
                "--auth-local=trust",
                "--auth-host=reject",
            ]
        )
        started = False
        try:
            # No TCP listener; the socket directory is private to this process (0700).
            run(
                [
                    str(PG / "pg_ctl"),
                    "-D",
                    str(data),
                    "-l",
                    str(work / "server.log"),
                    "-o",
                    f"-p 55432 -k {work} -c listen_addresses=''",
                    "-w",
                    "-t",
                    "30",
                    "start",
                ]
            )
            started = True
            run(
                [
                    str(PG / "createdb"),
                    "-h",
                    str(work),
                    "-p",
                    "55432",
                    "-U",
                    "yaradec_test",
                    "-E",
                    "UTF8",
                    "yaradec_phase20_1",
                ]
            )
            dsn = f"host={work} port=55432 user=yaradec_test dbname=yaradec_phase20_1"
            import psycopg

            with psycopg.connect(dsn) as connection:
                row = connection.execute(
                    "SELECT version(), current_database(), current_user, "
                    "current_setting('server_encoding'), current_setting('client_encoding')"
                ).fetchone()
                assert row and row[3:] == ("UTF8", "UTF8"), row
                results["database"] = list(row)
            env = {**os.environ, "YARADEC_TEST_DSN": dsn}
            for name, target in [
                ("nine-integration", "tests/production/test_service.py"),
                ("full-pytest", "tests"),
            ]:
                with (OUT / f"{name}.log").open("w") as output:
                    result = subprocess.run(
                        [str(ROOT / ".venv/bin/python"), "-m", "pytest", target, "-q"],
                        cwd=ROOT,
                        env=env,
                        stdout=output,
                        stderr=subprocess.STDOUT,
                        timeout=300,
                    )
                results[name] = {"returncode": result.returncode, "log": f"{name}.log"}
        finally:
            if started:
                run([str(PG / "pg_ctl"), "-D", str(data), "-m", "fast", "-w", "-t", "30", "stop"])
                results["cleanup"] = "stopped and temporary cluster removed"
            (OUT / "regression.json").write_text(json.dumps(results, indent=2) + "\n")
            log.close()
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
