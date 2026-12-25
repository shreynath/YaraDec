"""Inspect actual local container controls without dumping environment secrets."""

import json
import subprocess
from pathlib import Path


def main() -> None:
    names = ["yaradec-phase10-api-1", "yaradec-phase10-worker-1"]
    reports = []
    for name in names:
        raw = json.loads(subprocess.check_output(["docker", "inspect", name]))[0]
        host = raw["HostConfig"]
        config = raw["Config"]
        checks = {
            "nonroot": config["User"] == "10001:10001",
            "read_only_root": host["ReadonlyRootfs"],
            "all_capabilities_dropped": "ALL" in host["CapDrop"],
            "no_new_privileges": any("no-new-privileges" in x for x in host["SecurityOpt"]),
            "memory_bound": host["Memory"] == 1536 * 1024**2,
            "cpu_bound": host["NanoCpus"] == 2000000000,
            "pid_bound": host["PidsLimit"] == 64,
            "no_host_or_socket_mount": not any(m["Type"] == "bind" for m in raw["Mounts"]),
        }
        status = subprocess.check_output(
            [
                "docker",
                "exec",
                name,
                "python",
                "-c",
                (
                    'lines=open("/proc/self/status").read().splitlines();'
                    'print("\\n".join(x for x in lines if '
                    'x.startswith(("Uid:","NoNewPrivs:","Seccomp:"))))'
                ),
            ],
            text=True,
        )
        checks["seccomp_active"] = "Seccomp:\t2" in status
        if name.endswith("worker-1"):
            outcome = subprocess.run(
                [
                    "docker",
                    "exec",
                    name,
                    "python",
                    "-c",
                    'import socket; socket.create_connection(("1.1.1.1",443),timeout=2)',
                ],
                capture_output=True,
                timeout=5,
            )
            checks["egress_connection_blocked"] = outcome.returncode != 0
        else:
            bindings = host["PortBindings"]["8000/tcp"]
            checks["loopback_only"] = all(b["HostIp"] == "127.0.0.1" for b in bindings)
        reports.append({"service": name, "checks": checks, "linux_status": status})
    report = {
        "services": reports,
        "passed": all(all(r["checks"].values()) for r in reports),
        "native_isolation": "not implemented; native analysis disabled",
        "limitations": [
            "Container inspection is not an independent penetration test.",
            "Base-image and object-server vulnerability scans remain outstanding.",
        ],
    }
    Path("build/phase10/security-audit.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
