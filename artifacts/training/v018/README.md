# Source slot-use limits v0.18

## Completed training result

The selected trained checkpoint is epoch5: 174/192 structural recoveries
(90 validation, 84 test), 24/24 composition probes, and 1,230/1,230 older
regressions. It preserves every success from the references below and fixes
three additional structural cases. Eighteen structural cases remain. The
trained checkpoint supersedes the frozen preflight as the research reference;
it is not deployment-qualified. All four epoch checkpoints and the completed
run root are verified on GitHub and removed locally. The run-root upload was
recovered using nine verified parts; `archive-recovery.json` records the
source-file inventory and remote receipts. The next continuation is documented
in `../v019/README.md`.

## Frozen preflight and training design

The final frozen-checkpoint fallback preflight passed all preservation comparisons:
90/96 structural validation and 81/96 test (171/192), 24/24 composition probes,
and 1,230/1,230 older regressions. `Curriculum_000860` now produces its exact
condition and passes compiler verification (candidate rank10, approximately
0.69 seconds in this audit). Every accepted case from v0.13, v0.17, the v0.17
operator-only preflight, and the 169-case count-only preflight is retained.
`../research-reference.json` records this stronger frozen reference and its
verified remote weight archive. It is a research promotion, not deployment:
21 structural development cases remain unresolved, and incremental recovery
beyond the deterministic core has not been demonstrated.

The active candidate uses `configs/scratch_raw_to_yara_74m_v018_fallback.json`.
The slot-count-only and ordered-slot configurations are separate, frozen
development experiments; their audits remain reviewable rather than overwritten.

v0.17 epoch3 recovered 149/192 structural cases, all 24 composition probes, and
all 1,230 older regressions. It still replaced the second use of operand `1`
with operand `3` in `Curriculum_000860`, and lost four other structural successes
from the operator-only preflight. It did not satisfy union preservation.

The optional `input-operators-and-slots-v1` decoder extends operator guidance
with a budget for each operand-slot token, computed solely from its count in
encoded compiler evidence. Every greedy or beam prefix has its own remaining
budget; a slot is suppressed after that prefix consumes its available uses.
Repeated source slots remain available for repeated output uses. This does not
choose slot positions or recover an expression. ASCII fallback still exists,
and compiler comparison remains mandatory for every accepted proposal.

All existing primary/replay, older-suite, and probe targets fit these budgets.
Their row counts overlap and are not independent samples. The coverage check
does not establish that the restriction is complete for unseen compiler constructs;
deployment qualification remains separate. The old decoding policies retain
their original fingerprints and behavior. New bundles must carry the new policy
fingerprint. Unit checks cover exhaustion, absent slots, independent beam-prefix
counts, greedy/runtime agreement, and unchanged operator-only decoding.

The preflight evaluates the already-selected v0.17 epoch3 with frozen weights,
before any new learning. Full case journals and reference comparisons are kept
in the separate preflight directories. The training continuation keeps 73,900,032
parameters and restores the same optimizer. Four epochs (4–7) use learning rate
1e-6. Masked-read training replay rises from four to six draws per existing row;
all previous replay remains. The immutable corpora provide 4,985 training rows
and 11,316 draws per epoch. No new corpus or held-out training row is introduced.
Training cross-entropy remains unconstrained; guidance is applied during decoding.

The count-only experiment reached 169/192 structural recoveries, all 24 probes,
and all 1,230 regressions. It retained the v0.17 and earlier operator-only preflight
successes, but the original operand-reuse case still placed slots incorrectly.
Numeric subsequence guidance fixed that operand order but repeated a comparison
operator instead. Applying it alone reached 164/192 and could lose count-only
successes, so it is not the primary decoding path.

The final bounded policy first runs the count-only decoder and immediately returns
any compiler-verified success. Only after failure does it retry with both numeric
subsequence order and source-derived operator-use budgets. It shares the same
weights; it does not use a second model or stored evaluation answers. Both paths
use beam width eight: the total bound is two greedy/beam passes and 18 candidate
verifications. Audit reports explicitly record these bounds and the policy
fingerprint. This additional search cost must not be described as a same-budget
model-only improvement. Greedy training monitoring uses the primary path; the
full verification audits use the complete policy. The input restrictions are
validated against all existing corpus targets but remain unqualified for unseen
compiler constructs and external deployment.

Only the required checkpoint was restored, including its optimizer for continued
training. Its archive was size/SHA-256 verified, and run metadata is reused from
the checked-in review. The restored parent is removed after the child loads it,
with a cleanup receipt. Completed child artifacts follow verified GitHub backup
and local pruning. No candidate replaces all earlier references or deploys
automatically; complete case preservation and independent qualification are required.

The new continuation protects the final preflight's 171 accepted structural
cases, all probes, and all regressions. Validation-only checkpoint selection
requires preserving all 90 accepted validation cases; full audits check all
remaining preserved identifiers after selection. The frozen reference stays
available if further training loses any of them.
