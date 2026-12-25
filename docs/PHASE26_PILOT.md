# Controlled local participant handoff

No participant has been enrolled or contacted. No independent human onboarding
result is claimed. Use the existing PHASE13 contributor manifest and pilot procedures;
this document adds the offline release entry point rather than another participant system.

An operator must approve the recipient, artifact disclosure and redistribution rights
before handing over a package. Supply the release ZIP plus its SHA256 through a
trusted channel. The recipient needs their own CPython 3.13/macOS ARM64 installation.
Follow LOCAL_GUIDE.md; optionally replay `first_user.py` using the installed venv.
This automation is a diagnostic aid, not independent human usability evidence.

Use the bundled project-authored benign example first. For other compiled artifacts,
record owner permission and provenance using the existing contributor template.
Do not include proprietary rules, private keys, plaintext, host identifiers, access
tokens or raw logs in feedback. Report only release hash, Python/macOS versions,
command name, exit code, status code, step number and a manually reviewed description.
Generated JSON may contain local paths or recovered rule content: review before sharing.
Keep input and result hashes private unless their disclosure is approved.

Ask the participant to independently complete installation, diagnostics, recovery,
export, verification-level inspection, the disposable crypto demo and cleanup.
Record attempted/failed steps verbatim with consent; do not pre-fill success fields.
Delete only the dedicated demonstration directory and its venv after retaining any
explicitly desired result. `pip uninstall yaradec yaradec-crypto` removes the product;
remove its dedicated venv to remove remaining dependencies. Preserve real user files.

Native verification requires a separately authorized Linux host with current signed
host/boot/image-bound isolation evidence. Hosted pilot access has independent operator,
identity, TLS, tenant-isolation, incident, retention and deletion gates. This local
handoff neither opens an API nor satisfies those hosted gates.
