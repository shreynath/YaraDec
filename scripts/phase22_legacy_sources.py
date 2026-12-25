"""Acquire hash-pinned upstream specifications and fixture publication history."""

import concurrent.futures
import hashlib
import json
import re
import urllib.parse
import urllib.request
from pathlib import Path

OUT = Path("build/phase22/legacy")
FILES = [
    "libyara/include/yara/arena.h",
    "libyara/include/yara/types.h",
    "libyara/include/yara/exec.h",
    "libyara/include/yara/re.h",
    "libyara/include/yara/compiler.h",
    "libyara/arena.c",
    "libyara/exec.c",
]


def fetch(item):
    url, target = item
    request = urllib.request.Request(url, headers={"User-Agent": "YaraDec-research-provenance"})
    with urllib.request.urlopen(request, timeout=45) as response:
        data = response.read(12 * 1024 * 1024 + 1)
    if len(data) > 12 * 1024 * 1024:
        raise ValueError("bounded acquisition exceeded")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return {
        "url": url,
        "path": str(target),
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    tags = {}
    for line in Path("build/phase22/yara-tag-refs.txt").read_text().splitlines():
        sha, ref = line.split()
        tag = ref.split("/")[-1].removesuffix("^{}")
        if tag not in tags or ref.endswith("^{}"):
            tags[tag] = sha
    selected = ["v4.0.0", "v4.1.0", "v4.2.0", "v4.2.3", "v4.3.0", "v4.4.0", "v4.5.0"]
    tasks = [
        (
            f"https://raw.githubusercontent.com/VirusTotal/yara/{tags[tag]}/{file}",
            OUT / tag / file.replace("/", "_"),
        )
        for tag in selected
        for file in FILES
    ]
    for repo, path, slug in [
        ("Velocidex/velociraptor", "artifacts/testdata/files/test.yarac", "velociraptor"),
        ("milankovo/YaraVM", "compiled_rules/test.yar.bin", "yaravm"),
        ("packgenome/PackGenome-Artifacts", "Evaluation/yaraRules", "packgenome"),
    ]:
        tasks.append(
            (
                f"https://api.github.com/repos/{repo}/commits?path="
                + urllib.parse.quote(path)
                + "&per_page=100",
                OUT / f"{slug}-history.json",
            )
        )
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        acquisitions = list(pool.map(fetch, tasks))
    versions = []
    for tag in selected:
        arena = (OUT / tag / "libyara_include_yara_arena.h").read_text()
        versions.append(
            {
                "tag": tag,
                "commit": tags[tag],
                "arena_version": int(re.search(r"#define YR_ARENA_FILE_VERSION\s+(\d+)", arena)[1]),
            }
        )
    (OUT / "source-manifest.json").write_text(
        json.dumps({"versions": versions, "acquisitions": acquisitions}, indent=2) + "\n"
    )
    print(json.dumps(versions))


if __name__ == "__main__":
    main()
