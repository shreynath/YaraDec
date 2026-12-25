"""Independent finite verifier checker, pinned to YARA 4.5.2 re.c.

No yaradec imports. Reads raw arena sections and AC pool references itself.
Supported symbolic execution: LITERAL, MATCH, JUMP, SPLIT_A/B and bounded
REPEAT_START/END. A state retains pc, consumed word, repetition stack, and
branch trace. Unsupported opcodes, cycles, bounds and missing edges fail closed.
This is a finite-language proof, not an arbitrary scanner equivalence engine.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

OUT = Path("build/phase20_1")
PATHS = {
    "original": Path(
        "build/phase16/public-artifacts/objects/sha256/f4/"
        "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
    ),
    "candidate": Path("build/phase19_2/recompiled.yarc"),
}
# Pinned libyara/include/yara/re.h numeric constants. No project opcode imports.
WIDTHS = {0xA2: 2, 0xAD: 1, 0xC0: 4, 0xC1: 4, 0xC2: 3, 0xC3: 9, 0xC4: 9, 0xC5: 9, 0xC6: 9}


def section(data: bytes, number: int) -> bytes:
    assert data[:6] == b"YARA\x15\x0c"
    offset, size = struct.unpack_from("<QI", data, 6 + number * 12)
    assert offset + size <= len(data)
    return data[offset : offset + size]


def language(code: bytes, entry: int) -> dict:
    pending = [(entry, b"", (), ())]
    accepted = []
    states = []
    while pending:
        pc, word, stack, trace = pending.pop()
        assert len(states) < 200000 and len(word) <= 4096 and len(trace) <= 4096
        op = code[pc]
        assert op in WIDTHS, f"unsupported opcode {op:02x}"
        width = WIDTHS[op]
        assert len(code[pc : pc + width]) == width
        states.append((pc - entry, word.hex(), stack))
        nxt = pc + width
        trace = trace + ((pc - entry, len(word), stack),)
        if op == 0xAD:
            assert not stack
            accepted.append((word, trace))
        elif op == 0xA2:
            pending.append((nxt, word + code[pc + 1 : pc + 2], stack, trace))
        elif op == 0xC2:
            pending.append((pc + struct.unpack_from("<h", code, pc + 1)[0], word, stack, trace))
        elif op in (0xC0, 0xC1):
            target = pc + struct.unpack_from("<h", code, pc + 2)[0]
            branches = [nxt, target] if op == 0xC0 else [target, nxt]
            for branch in reversed(branches):
                pending.append((branch, word, stack, trace))
        else:
            minimum, maximum, delta = struct.unpack_from("<HHi", code, pc + 1)
            assert 0 <= minimum <= maximum <= 256 and maximum > 0
            if op in (0xC3, 0xC5):
                branches = [(nxt, stack + (0,))]
                if minimum == 0:
                    branches.append((pc + delta, stack))
                if op == 0xC5:
                    branches.reverse()
            else:
                assert stack, "repeat end without initialized frame"
                count = stack[-1] + 1
                continuing = (pc + delta, stack[:-1] + (count,))
                exiting = (nxt, stack[:-1])
                if count < minimum:
                    branches = [continuing]
                elif count < maximum:
                    branches = [continuing, exiting] if op == 0xC4 else [exiting, continuing]
                else:
                    assert count == maximum
                    branches = [exiting]
            for branch, counters in reversed(branches):
                pending.append((branch, word, counters, trace))
    words = sorted({w for w, _ in accepted})
    prefix_free = not any(a != b and b.startswith(a) for a in words for b in words)
    return {
        "words": [w.hex() for w in words],
        "prefix_free": prefix_free,
        "path_count": len(accepted),
        "states_explored": len(states),
        "ordered_paths": [{"word": w.hex(), "trace": t} for w, t in accepted],
        "state_trace_sha256": hashlib.sha256(json.dumps(states).encode()).hexdigest(),
    }


def raw_graph(code: bytes, entry: int) -> list[tuple[int, str]]:
    """Decode complete reachable bytes independently, including opaque CLASS predicates."""
    widths = {**WIDTHS, 0xA5: 34}
    pending = [entry]
    seen = {}
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        assert len(seen) < 4096 and 0 <= pc < len(code)
        op = code[pc]
        assert op in widths
        width = widths[op]
        raw = code[pc : pc + width]
        assert len(raw) == width
        seen[pc] = raw.hex()
        if op == 0xAD:
            continue
        if op == 0xC2:
            pending.append(pc + struct.unpack_from("<h", code, pc + 1)[0])
            continue
        pending.append(pc + width)
        if op in (0xC0, 0xC1):
            pending.append(pc + struct.unpack_from("<h", code, pc + 2)[0])
        elif op in (0xC3, 0xC4, 0xC5, 0xC6):
            pending.append(pc + struct.unpack_from("<i", code, pc + 5)[0])
    return [(pc - entry, raw) for pc, raw in sorted(seen.items())]


def verify_atoms(data: bytes, record: dict) -> list:
    raw_string = section(data, 3)[record["index"] * 56 : (record["index"] + 1) * 56]
    flags, index, fixed, rule_index, length = struct.unpack_from("<IIqIi", raw_string)
    assert index == record["index"] and flags == record["flags"]
    assert fixed & ((1 << 64) - 1) == 0xFFFABADAFABADAFF, "fixed offset excluded"
    assert rule_index == record["rule_index"] and length == record["length"]
    assert struct.unpack_from("<II", raw_string, 32) == (0xFFFFFFFF, 0xFFFFFFFF)
    assert not flags & (0x2000 | 0x4000), "chained strings excluded"
    sid, off = struct.unpack_from("<II", raw_string, 24)
    payload = b"" if sid == 0xFFFFFFFF else section(data, sid)[off : off + length]
    assert payload.hex() == record["payload"]
    # Bind all ledger bytes back to the raw arena independently.
    code = section(data, 7)
    for program in record["programs"]:
        for direction in ("forward", "backward"):
            assert raw_graph(code, program[direction]["entry"]) == [
                (n["relative"], n["raw_hex"]) for n in program[direction]["nodes"]
            ]
            for node in program[direction]["nodes"]:
                raw = bytes.fromhex(node["raw_hex"])
                assert code[node["offset"] : node["offset"] + len(raw)] == raw
    pool = section(data, 10)
    # Section IDs independently checked against pinned arena.h.
    refs = []
    for pos in range(0, len(pool), 40):
        sid, off = struct.unpack_from("<II", pool, pos)
        if sid == 3 and off == record["index"] * 56:
            f = struct.unpack_from("<II", pool, pos + 8)
            b = struct.unpack_from("<II", pool, pos + 16)
            refs.append((pos // 40, f, b, struct.unpack_from("<H", pool, pos + 32)[0]))
    assert refs, "no AC entries"
    atoms = record["atoms"]
    assert {r[0] for r in refs} == {a["pool_index"] for a in atoms}
    transitions = section(data, 8)
    matches = section(data, 9)
    for atom in atoms:
        state = 0
        for byte in bytes.fromhex(atom["data"]):
            slot = state + byte + 1
            value = struct.unpack_from("<I", transitions, slot * 4)[0]
            assert value & 511 == byte + 1
            state = value >> 9
        head = struct.unpack_from("<I", matches, state * 4)[0] - 1
        reached = set()
        while head >= 0 and head not in reached:
            reached.add(head)
            sid, off = struct.unpack_from("<II", pool, head * 40 + 24)
            if sid != 10:
                break
            head = off // 40
        assert atom["pool_index"] in reached
        row = next(r for r in refs if r[0] == atom["pool_index"])
        assert atom["backtrack"] == row[3]
        if record["programs"]:
            assert any(
                row[1] == (7, p["forward"]["entry"]) and row[2] == (7, p["backward"]["entry"])
                for p in record["programs"]
            )
        else:
            assert row[1] == row[2] == (0xFFFFFFFF, 0xFFFFFFFF)
    return sorted((a["data"], a["backtrack"]) for a in atoms)


def main() -> None:
    ledger = json.loads((OUT / "five-rule-ledger.json").read_text())
    data = {side: path.read_bytes() for side, path in PATHS.items()}
    results = []
    for row in ledger:
        a, b = row["original"], row["candidate"]
        for side, record in [("original", a), ("candidate", b)]:
            raw = data[side]

            def text_ref(ref):
                sid, off = ref
                blob = section(raw, sid)
                return blob[off : blob.index(b"\0", off)].decode("utf-8")

            string = section(raw, 3)[record["index"] * 56 : (record["index"] + 1) * 56]
            assert text_ref(struct.unpack_from("<II", string, 48)) == record["identifier"]
            rule = section(raw, 1)[record["rule_index"] * 56 : (record["rule_index"] + 1) * 56]
            assert text_ref(struct.unpack_from("<II", rule, 16)) == row["rule"]
            sid, off = struct.unpack_from("<II", rule, 48)
            assert sid == 0
            assert text_ref(struct.unpack_from("<II", section(raw, 0), off)) == row["namespace"]
        assert verify_atoms(data["original"], a) == verify_atoms(data["candidate"], b)
        result = {
            "namespace": row["namespace"],
            "rule": row["rule"],
            "string": a["identifier"],
            "input_sha256": {s: hashlib.sha256(d).hexdigest() for s, d in data.items()},
            "atom_paths_backtracks_equal": True,
        }
        if b["payload"]:
            assert a["flags"] ^ b["flags"] == 1024
            assert a["modifiers"] == b["modifiers"] == ["ascii", "nocase"]
            assert not a["internal_fragment"] and not b["internal_fragment"]
            forward = language(section(data["original"], 7), a["programs"][0]["forward"]["entry"])
            backward = language(section(data["original"], 7), a["programs"][0]["backward"]["entry"])
            assert forward["words"] == [b["payload"]] and backward["words"] == [""]
            assert len(bytes.fromhex(b["payload"])) > 4
            # Every atom begins at the verification origin: scanner subtracts depth.
            assert all(x["backtrack"] == len(bytes.fromhex(x["data"])) for x in a["atoms"])
            result.update(
                status="COMPILER_OPTIMIZATION_DIFFERENCE",
                model="ASCII nocase fixed literal; zero-consuming backward MATCH; "
                "same complete atom paths and backtracks; offset deduplication unchanged",
                original_forward=forward,
                original_backward=backward,
            )
        else:
            assert a["flags"] == b["flags"] and a["modifiers"] == b["modifiers"]
            direction = "forward" if a["identifier"] == "$jstring21" else "backward"
            other = "backward" if direction == "forward" else "forward"
            for pa, pb in zip(a["programs"], b["programs"], strict=True):
                assert [n["raw_hex"] for n in pa[other]["nodes"]] == [
                    n["raw_hex"] for n in pb[other]["nodes"]
                ]
            la = language(section(data["original"], 7), a["programs"][0][direction]["entry"])
            lb = language(section(data["candidate"], 7), b["programs"][0][direction]["entry"])
            assert la["words"] == lb["words"] and la["prefix_free"] and lb["prefix_free"]
            result.update(
                status="PROVEN_EQUIVALENT_WITHIN_MODEL",
                direction=direction,
                model="complete finite directional literal language; initialized repeat "
                "stack/counters; prefix-free acceptance gives unique length per "
                "origin; equal other verifier and atoms; ASCII and wide scaling "
                "only when corresponding flags set; no resource-error equivalence",
                original=la,
                candidate=lb,
            )
        results.append(result)
    (OUT / "restricted-proofs.json").write_text(json.dumps(results, indent=2) + "\n")
    print([(r["rule"], r["status"]) for r in results])


if __name__ == "__main__":
    main()
