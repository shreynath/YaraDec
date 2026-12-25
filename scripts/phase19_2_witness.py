"""Build benign witnesses for the Mailstrix regex-flag differences.

The generated files stay under build/. Pattern text is not printed.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(
    "build/phase19_2/source-bundle/namespaces/"
    "00466-3a6cca4152be-sigbase-apt_unc3886_virtualpita.yar.yar"
)
OUT = Path("build/phase19_2/samples")


def _token(identifier: str) -> str:
    for line in ROOT.read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith(identifier):
            return stripped.split("=", 1)[1].strip().split()[0]
    raise SystemExit(f"missing {identifier}")


class Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.index = 0

    def parse(self) -> list[object]:
        nodes = self._sequence()
        if self.index != len(self.text):
            raise ValueError(f"unparsed at {self.index}")
        return nodes

    def _sequence(self) -> list[object]:
        nodes: list[object] = []
        while self.index < len(self.text) and self.text[self.index] != ")":
            nodes.append(self._atom())
        return nodes

    def _atom(self) -> object:
        char = self.text[self.index]
        if char == "\\":
            node: object = ("lit", self._escape())
        elif char == ".":
            self.index += 1
            node = ("any",)
        elif char == "(":
            self.index += 1
            inner = self._sequence()
            if self.index >= len(self.text) or self.text[self.index] != ")":
                raise ValueError("unclosed group")
            self.index += 1
            node = ("group", inner)
        else:
            node = ("lit", char.encode())
            self.index += 1
        return self._quantify(node)

    def _escape(self) -> bytes:
        self.index += 1
        char = self.text[self.index]
        self.index += 1
        if char == "x":
            value = int(self.text[self.index : self.index + 2], 16)
            self.index += 2
            return bytes([value])
        mapping = {"n": b"\n", "r": b"\r", "t": b"\t", "s": b" "}
        return mapping.get(char, char.encode())

    def _quantify(self, node: object) -> object:
        if self.index >= len(self.text):
            return node
        char = self.text[self.index]
        if char == "?":
            self.index += 1
            return ("opt", node)
        if char == "{":
            close = self.text.find("}", self.index)
            body = self.text[self.index + 1 : close]
            self.index = close + 1
            if "," in body:
                left, right = body.split(",", 1)
                minimum = int(left) if left else 0
                maximum = int(right) if right else minimum
            else:
                minimum = maximum = int(body)
            return ("repeat", minimum, maximum, node)
        return node


def emit(nodes: list[object], *, any_byte: int, optional: bool) -> bytes:
    out = bytearray()
    for node in nodes:
        kind = node[0]
        if kind == "lit":
            out.extend(node[1])
        elif kind == "any":
            out.append(any_byte)
        elif kind == "group":
            out.extend(emit(node[1], any_byte=any_byte, optional=optional))
        elif kind == "opt":
            if optional:
                out.extend(emit([node[1]], any_byte=any_byte, optional=optional))
        elif kind == "repeat":
            count = node[2] if optional else node[1]
            for _ in range(count):
                out.extend(emit([node[3]], any_byte=any_byte, optional=optional))
        else:
            raise ValueError(kind)
    return bytes(out)


def main() -> None:
    token = _token("$re1")
    if not token.endswith("/s"):
        raise SystemExit("dot-all suffix missing")
    inner = token[1 : token.rfind("/")]
    nodes = Parser(inner).parse()
    OUT.mkdir(parents=True, exist_ok=True)
    ordinary = emit(nodes, any_byte=0x41, optional=False)
    skipped = emit(nodes, any_byte=0x41, optional=True)
    newline = emit(nodes, any_byte=0x0A, optional=True)
    negative = bytearray(ordinary)
    if negative:
        negative[0] ^= 0x01
    (OUT / "dotall-ordinary.bin").write_bytes(ordinary)
    (OUT / "dotall-optional-off.bin").write_bytes(skipped)
    (OUT / "dotall-newline.bin").write_bytes(newline)
    (OUT / "dotall-negative.bin").write_bytes(bytes(negative))
    (OUT / "empty.bin").write_bytes(b"")
    print(
        {
            "ordinary_len": len(ordinary),
            "optional_off_len": len(skipped),
            "newline_len": len(newline),
            "newline_count": newline.count(0x0A),
            "ordinary_sha256": hashlib.sha256(ordinary).hexdigest(),
        }
    )


if __name__ == "__main__":
    main()
