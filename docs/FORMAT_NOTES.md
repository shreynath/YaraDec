# Confirmed YARA 4.5.8 format notes

These facts were checked against VirusTotal/YARA tag `v4.5.8`, commit
`84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8`.

- `YR_ARENA_FILE_VERSION` is 21.
- The packed file header is four magic bytes (`YARA`), one version byte, and
  one buffer-count byte.
- Each packed buffer entry contains a little-endian `uint64_t` file offset and
  `uint32_t` size, for 12 bytes total.
- Compiler arenas use 12 buffers. Buffer 6 is condition code and buffer 11 is
  the summary.
- Serialized arena references are two `uint32_t` values: buffer ID and offset.
- After the contiguous buffers, the file stores zero or more relocation-site
  references through end of file; it does not store a relocation count.
- Jump offsets are signed 32-bit values relative to the jump opcode.
- `OP_INIT_RULE` consumes a 32-bit jump plus a 32-bit rule index.
- Immediate/pointer operands used by `OP_PUSH`, `OP_IMPORT`, `OP_OF`, and the
  memory operations occupy eight bytes in the supported 64-bit layout.
- Canonical `for` bytecode initializes memory slots with `OP_CLEAR_M`, starts
  an iterator with `OP_ITER_START_*`, advances with `OP_ITER_NEXT`, uses
  `OP_JTRUE_P` to exit on exhaustion, accumulates match/iteration counts with
  `OP_ITER_CONDITION`, jumps back with `OP_JTRUE_P`, and releases state with
  `OP_ITER_END`. Recovery validates this scaffold before rendering a loop.
- `OP_JTRUE_P`, `OP_JFALSE_P`, and `OP_JL_P` consume their tested stack value;
  they cannot be treated as ordinary non-popping CFG predicates.
- Nested loops allocate frames after all internal and user variables of outer
  loops. Array iterators yield one object; dictionary iterators push value then
  key so compiler-emitted `OP_POP_M` instructions bind key before value.
- `OP_CALL` carries a relocated argument-format string. Function objects and
  arguments are already on the stack; the format length determines the exact
  argument count. `OP_INDEX_ARRAY` and `OP_LOOKUP_DICT` consume an object and
  a typed index/key respectively.
- Buffer 7 contains the pattern VM program. The verified instruction range is
  `0xA0` through `0xC6`; operands are opcode-specific and bounded before use.
- Buffer 10 stores 40-byte `YR_AC_MATCH` records. Its forward and backward
  RE-code references can describe suffix and reversed-prefix verification
  around a selected atom; decoding only the forward reference is unsound.
- Large non-greedy range-any nodes are split at the exact
  `YR_STRING_CHAINING_THRESHOLD` of 200. Later 56-byte string records point to
  the previous fragment and retain signed 32-bit minimum/maximum gap bounds.
- `OP_INT_TO_DBL` numerically converts the selected stack value. It does not
  reinterpret the integer's bits as an IEEE-754 value; direct double literals
  are the case that require bit reinterpretation of an immediate.

Structure sizes in `configs/yara_4_5_8.yaml` were exercised against files
compiled by `yara-python` 4.5.4. On 2026-11-13, the exact 4.5.8 tag was also
built in Ubuntu ARM64 and its 19 upstream tests passed. The repository's
container workflow generates exact 4.5.8 artifacts for host-side integration
checks.

The file is a serialized arena, not encrypted data. The parser intentionally
accepts only the pinned 64-bit little-endian compiler layout.
