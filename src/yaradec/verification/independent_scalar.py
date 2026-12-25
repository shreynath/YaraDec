"""Independent, finite-sample scalar VM interpreter.

No main decoder, CFG, IR or symbolic-execution imports. Opcode encodings and
undefined rules are transcribed from pinned upstream exec.h/exec.c. Supports
only public non-global rules without strings, externals, modules or loops.
This is a checker for recorded inputs, not a proof of source equivalence.
"""

from __future__ import annotations

import struct


class OutsideSubset(ValueError):
    pass


def _signed(n: int) -> int:
    return (n + 2**63) % 2**64 - 2**63


def evaluate(artifact: bytes, file_size: int, steps: int = 100000) -> dict[int, bool]:
    if len(artifact) > 32 * 1024**2 or artifact[:6] != b"YARA\x15\x0c":
        raise OutsideSubset("unsupported arena")
    sections = []
    try:
        for i in range(12):
            off, size = struct.unpack_from("<QI", artifact, 6 + 12 * i)
            if off + size > len(artifact):
                raise OutsideSubset("invalid section extent")
            sections.append(artifact[off : off + size])
        rules, strings, _ = struct.unpack("<III", sections[11])
        if strings or len(sections[1]) != (rules + 1) * 56:
            raise OutsideSubset("strings or invalid rule records")
        for i in range(rules):
            if struct.unpack_from("<I", sections[1], i * 56)[0] != 0:
                raise OutsideSubset("private/global/disabled rule")
        code = sections[6]
        widths = {
            13: 8,
            28: 8,
            29: 8,
            37: 0,
            47: 4,
            48: 4,
            49: 4,
            50: 4,
            63: 1,
            64: 2,
            65: 4,
            66: 0,
            77: 0,
            255: 0,
            1: 0,
            2: 0,
            3: 0,
            10: 0,
            **{i: 0 for i in range(100, 111)},
        }
        boundaries = set()
        cursor = 0
        while cursor < len(code):
            boundaries.add(cursor)
            op = code[cursor]
            if op not in widths or cursor + 1 + widths[op] > len(code):
                raise OutsideSubset(f"unsupported or truncated opcode {op}")
            cursor += 1 + widths[op]
        stack: list[int | None] = []
        output: dict[int, bool] = {}
        pc = 0
        for _ in range(steps):
            start = pc
            if pc not in boundaries:
                raise OutsideSubset("invalid instruction boundary")
            op = code[pc]
            pc += 1
            if op == 255:
                if pc != len(code) or stack or len(output) != rules:
                    raise OutsideSubset("invalid halt state")
                return output
            if op == 28:
                index = struct.unpack_from("<I", code, pc + 4)[0]
                if index >= rules or stack:
                    raise OutsideSubset("invalid rule entry")
                pc += 8
            elif op == 29:
                index = struct.unpack_from("<Q", code, pc)[0]
                pc += 8
                if index >= rules or index in output:
                    raise OutsideSubset("invalid rule exit")
                output[index] = bool(stack.pop())
                if stack:
                    raise OutsideSubset("nonempty rule stack")
            elif op in (13, 63, 64, 65):
                n = widths[op]
                raw = int.from_bytes(code[pc : pc + n], "little")
                pc += n
                stack.append(None if raw == 0xFFFABADAFABADAFF else _signed(raw))
            elif op == 66:
                stack.append(None)
            elif op == 37:
                stack.append(file_size)
            elif op in (47, 48, 49, 50):
                relative = struct.unpack_from("<i", code, pc)[0]
                pc += 4
                value = stack.pop() if op in (48, 50) else stack[-1]
                take = value is not None and (bool(value) if op in (49, 50) else not value)
                if take:
                    pc = start + relative
            elif op in (3, 77, 110):
                v = stack.pop()
                stack.append(
                    int(v is not None)
                    if op == 77
                    else None
                    if v is None
                    else int(not v)
                    if op == 3
                    else _signed(-v)
                )
            else:
                b, a = stack.pop(), stack.pop()
                if op in (1, 2):
                    stack.append(int(bool(a) and bool(b)) if op == 1 else int(bool(a) or bool(b)))
                elif a is None or b is None:
                    stack.append(None)
                elif op in (10, 109):
                    if b == 0 or (a == -(2**63) and b == -1):
                        stack.append(None)
                    else:
                        q = (abs(a) // abs(b)) * (-1 if (a < 0) != (b < 0) else 1)
                        stack.append(q if op == 109 else a - q * b)
                elif op in (106, 107, 108):
                    stack.append(_signed(a + b if op == 106 else a - b if op == 107 else a * b))
                else:
                    stack.append(
                        int(
                            {
                                100: a == b,
                                101: a != b,
                                102: a < b,
                                103: a > b,
                                104: a <= b,
                                105: a >= b,
                            }[op]
                        )
                    )
        raise OutsideSubset("instruction step budget exceeded")
    except (struct.error, IndexError, KeyError) as exc:
        raise OutsideSubset("malformed scalar program") from exc
