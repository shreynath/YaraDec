# Security

Compiled rules are untrusted binary input. The parser enforces file-size,
instruction-count, relocation-count, string-length, and pattern-length limits,
checks every section range, and validates relocation sites and targets before
resolving them.

Inspection, disassembly, and recovery do not load the compiled file through
libyara. `yaradec validate` refuses to load a `.yarc` original unless the user
passes `--trust-compiled`. Use that flag only for self-generated artifacts and
perform third-party analysis in an isolated environment.

Do not commit malware, provider rule sets, large generated corpora, or model
weights. The ignore rules exclude common binary and research-data paths.

Ollama access is restricted by design to `http://127.0.0.1:11434`. Future
model integration must not send rules, samples, or prompts to cloud services.
