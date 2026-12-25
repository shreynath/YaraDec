"""Build benign exact-4.5.2 import-order, duplicate and placement controls."""

import json
import struct
import subprocess
from pathlib import Path

from yaradec.binary.parser import parse_compiled_file, read_c_string
from yaradec.disassembler.decoder import disassemble

OUT = Path("build/phase23/imports/fixtures")
MODULES = ["dotnet", "pe", "hash", "math", "console", "elf", "string"]


def imports(names):
    return "".join(f'import "{name}"\n' for name in names)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    logic = """rule Data { strings: $a = "benign" condition: $a }
rule Math { condition: math.abs(-7) == 7 }
rule String { condition: string.to_int("17") == 17 }
rule Hash { condition: hash.md5(0, filesize) == "d41d8cd98f00b204e9800998ecf8427e" }
rule PE { condition: pe.is_pe }
rule ELF { condition: defined elf.type }
rule Dotnet { condition: defined dotnet.version }
rule Console { condition: console.log("control-message") }
"""
    controls = {
        "order-left": [("main", imports(MODULES) + logic)],
        "order-right": [("main", imports(list(reversed(MODULES))) + logic)],
        "duplicate-left": [
            ("alpha", imports(MODULES) + "rule A {condition:true}"),
            ("beta", "rule B {condition:true}"),
        ],
        "duplicate-right": [
            ("alpha", imports(MODULES) + "rule A {condition:true}"),
            ("beta", imports(MODULES) + "rule B {condition:true}"),
        ],
        "placement-left": [
            ("alpha", imports(["console"]) + 'rule A {condition:console.log("before-pe")}'),
            ("beta", imports(["pe"]) + "rule B {condition:pe.is_pe == 0}"),
        ],
        "placement-right": [
            ("alpha", imports(["console", "pe"]) + 'rule A {condition:console.log("before-pe")}'),
            ("beta", imports(["pe"]) + "rule B {condition:pe.is_pe == 0}"),
        ],
    }
    for stem, parts in controls.items():
        manifest = []
        for index, (namespace, text) in enumerate(parts):
            name = f"{stem}-{index}.yar"
            (OUT / name).write_text(text)
            manifest.append(f"{namespace}\t/work/{name}\n")
        (OUT / (stem + ".tsv")).write_text("".join(manifest))
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{OUT.resolve()}:/work",
        "-v",
        f"{Path('scripts').resolve()}:/scripts:ro",
        "--entrypoint",
        "sh",
        "yaradec-yara:4.5.2",
        "-ec",
        "gcc /scripts/phase19_nscompile.c -lyara -o /work/nscompile; "
        'for manifest in /work/*.tsv; do name=$(basename "$manifest" .tsv); '
        '/work/nscompile "/work/$name.yarc" "$manifest"; done; cp /bin/true /work/benign-elf.bin',
    ]
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    (OUT / "compile.log").write_text(result.stdout + result.stderr)
    result.check_returncode()
    (OUT / "empty.bin").write_bytes(b"")
    (OUT / "text.bin").write_bytes(b"benign module order sample\n")
    pe = bytearray(1024)
    pe[:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x14C, 1, 0, 0, 0, 224, 0x102)
    struct.pack_into("<H", pe, 0x98, 0x10B)
    struct.pack_into("<I", pe, 0x98 + 32, 4096)
    struct.pack_into("<I", pe, 0x98 + 36, 512)
    struct.pack_into("<I", pe, 0x98 + 56, 8192)
    struct.pack_into("<I", pe, 0x98 + 60, 512)
    pe[0x178:0x180] = b".text\0\0\0"
    struct.pack_into("<IIII", pe, 0x180, 512, 4096, 512, 512)
    (OUT / "synthetic-pe.bin").write_bytes(pe)
    sequences = {}
    for path in OUT.glob("*.yarc"):
        arena = parse_compiled_file(path.read_bytes())
        sequences[path.name] = [
            {"offset": i.offset, "module": read_c_string(arena, i.reference, limit=1024)}
            for i in disassemble(arena)
            if i.name == "OP_IMPORT"
        ]
    (OUT / "import-sequences.json").write_text(json.dumps(sequences, indent=2) + "\n")
    (OUT / "compile-command.json").write_text(json.dumps(command, indent=2) + "\n")
    print({name: len(rows) for name, rows in sequences.items()})


if __name__ == "__main__":
    main()
