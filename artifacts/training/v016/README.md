# Identity-initialized capacity growth v0.16

Completed audits selected epoch1: structural 43/96 validation and 39/96 test
(82/192), composition 22/24, and all 1,230/1,230 older regressions. Four of the
eleven v0.15 structural losses were recovered, but two range-mask probes were
lost. No candidate retained the union of earlier validation successes, so no
promotion occurred. The selection preferred epoch1's six lost validation cases
over epoch4's higher 49/96 total with eight lost cases. Full reports and both
baseline comparisons are in `../YaraDec-Condition-74M-v0.16/`. All four checkpoints
and the run root were remotely verified, pruned locally, and published with receipts.

The experimental v0.15 epoch32 parent recovers all 24 inspected composition
probes and all 1,230 older regression cases, with 71/192 structural recoveries.
It still loses 11 structural successes relative to v0.13, which remains trusted.
This continuation targets those losses and increases local model capacity.

One encoder layer and one decoder layer are added, taking parameters from
66,549,760 to 73,900,032. All 277 existing tensors are copied unchanged. Seven
output projection tensors in the added pre-normalized residual blocks start at
zero, making those blocks identities. The other new tensors are randomly
initialized; there are no pretrained components. On 150 checked inputs (one
training row per structure and all 96 validation rows), the initial parent and
child logits are bit-identical. This is an initialization check, not deployment
qualification or a guarantee against losses during training. The small growth
test also confirms that added layers can receive nonzero gradients.

The optimizer resets for the expanded architecture and epoch numbering restarts.
Four epochs use learning rate 1e-5, then 5e-6 from epoch3. Patience covers the full
four-epoch cycle so the loss-only stopping rule does not prematurely discard the
requested validation candidates. All v0.15 replay remains; negated booleans,
range comparisons, numeric-size booleans, masked reads, and string-numeric
compositions receive one additional training draw per row. The same immutable
corpora provide 4,985 training rows and 10,771 draws per epoch. No held-out row,
new corpus, or changed token codec is introduced.

`lost-case-coverage.json` records the exact 11 structural losses to check after
training. Each family already has 67–159 training examples, and every target
token used by each lost case occurs in that family's training examples. None of
the 11 has an identical model input in training. Thus these are composition
generalization failures, rather than missing vocabulary; this coverage check
does not prove recovery. It does not change the running configuration or add
evaluation examples to training.

Selection requires the union of previously accepted structural and regression
validation identifiers from v0.13 and v0.15, in addition to 615/615 old validation
recoveries. Duplicate identifiers are counted once. Test and probe outcomes are
excluded from checkpoint selection. After selection, all three complete audits
are compared against both references before backup. A candidate that loses any
previous success remains experimental, regardless of its aggregate score. No
automatic baseline replacement or deployment occurs.

Only parent weights and state were extracted from the size/SHA-256-verified
archive; its optimizer remains in GitHub. The checked-in parent run metadata is
reused. Completed child checkpoints and reports are uploaded, verified remotely,
then removed locally. The existing small corpus stays available for reuse.
