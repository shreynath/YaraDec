# Compiler-evidence-guided decoding v0.17

Completed training selected epoch3: structural 76/96 validation and 73/96 test
(149/192), composition 24/24, and older regression 1,230/1,230. It preserves all
v0.15 and v0.16 successes, but `Curriculum_000860` is still wrong and four
operator-only preflight structural successes were lost. Union preservation
therefore failed. All four checkpoints and the run root were verified remotely,
pruned locally, and published with review reports and archive receipts.

The frozen-checkpoint decoding preflight completed: 75/96 structural validation
and 71/96 test (146/192), 24/24 composition probes, and 615/615 plus 615/615 older
regressions (1,230/1,230). It recovers ten of the original eleven lost structural
cases and retains every success from v0.15 and v0.16. The sole lost v0.13 success
is `Curriculum_000860`, a masked-read expression with a reused operand. The
combined preservation requirement is therefore still unmet. These gains result
from decoding guidance on frozen weights, not additional learning or deployment
qualification. All three reference comparisons are retained in `decoding-preflight/`.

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

The continuation retains the 73,900,032-parameter architecture, codecs,
corpora, and existing replay. Range arithmetic/comparison replay increases to
five draws per training row to address lost loop quantifiers and operand order.
Four additional epochs use learning rate 2e-6 and the existing optimizer. No
evaluation row is inserted into training and no new corpus is generated. The
preflight's 146 structural successes, all 24 probes, and all 1,230 regressions
become an additional preservation reference, alongside v0.13, v0.15, and v0.16.
Validation selection must retain the preflight's 75 accepted validation cases;
the old test-only loss remains a post-selection recovery requirement.
Selection and complete comparisons must retain earlier individual successes,
not merely raise totals. No automatic baseline replacement or deployment occurs.

The required completed parent checkpoint is temporarily retained using hard links
while its original archive is uploaded. This allocates no second copy of the
model or optimizer data and avoids another download. These links are removed
after the child has loaded the parent; original files remain governed by the
verified-backup pruning workflow. Child checkpoints and reports follow the same
upload, remote size/digest verification, local removal, and review publication.
