# Test fixtures

The `.yar` files are nonmalicious source fixtures. The exact-version
verification script compiles them with containerized YARA 4.5.8 into the
ignored `build/yara-4.5.8/` directory.

Malformed binary cases are generated in memory by `tests/helpers.py`, so the
test suite can mutate precise header, section-table, relocation, and opcode
fields without committing opaque binary blobs. Tests reject truncated headers,
bad magic, wrong versions/counts, noncontiguous or out-of-bounds sections,
malformed relocation tails and targets, unknown opcodes, truncated operands,
and jumps into operands.
