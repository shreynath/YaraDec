# Compiler-evidence-guided decoding v0.17

Ten of the 11 v0.15 structural failures emitted at least one whole operator
token absent from their compiled inputs. The optional `input-operators-v1`
policy suppresses those 30 operator-token types when absent from encoded
compiler evidence. It uses no expected condition or symbolic source recovery.
The model must still predict expression structure, operator order, slots, loop
quantifiers, and all other tokens. ASCII fallback remains possible: this is a
search constraint, not an equivalence check. Every proposed condition still
requires the existing compiler comparison. Beam width remains eight.

The policy is shared by training-time greedy monitoring and runtime greedy/beam
decoding. Training cross-entropy remains unconstrained, so the underlying model
continues learning the original targets. The manifest binds the operator table;
unknown policies, mismatched codecs, and missing bundle fingerprints are rejected.
The default disabled path preserves earlier decoding behavior. All 5,177 main
and replay rows, 4,100 old-suite rows, and 24 probes pass target-operator coverage
checks; these groups overlap and are not independent qualification samples.

The frozen v0.16 epoch1 checkpoint was selected before constrained evaluation,
using validation only. Full pre-training audits measure the decoding change
separately from further optimization, in `decoding-preflight/`. These are inspected
development benchmarks, not external deployment qualification.

The planned continuation retains the 73,900,032-parameter architecture, codecs,
corpora, and existing replay. Range arithmetic/comparison replay increases to
five draws per training row to address lost loop quantifiers and operand order.
Four additional epochs use learning rate 2e-6 and the existing optimizer. No
evaluation row is inserted into training and no new corpus is generated.
Selection and complete comparisons must retain earlier individual successes,
not merely raise totals. No automatic baseline replacement or deployment occurs.

The required completed parent checkpoint is temporarily retained using hard links
while its original archive is uploaded. This allocates no second copy of the
model or optimizer data and avoids another download. These links are removed
after the child has loaded the parent; original files remain governed by the
verified-backup pruning workflow. Child checkpoints and reports follow the same
upload, remote size/digest verification, local removal, and review publication.
