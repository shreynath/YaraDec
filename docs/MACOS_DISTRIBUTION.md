# macOS distribution procedure

YaraDec currently builds pure-Python Core/Crypto wheels and a ZIP containing a
platform-specific dependency wheelhouse. It does not build a standalone executable,
.app, .pkg or .dmg, and does not bundle Python. CFFI and cryptography wheels contain
ARM64 Mach-O code with upstream ad-hoc signatures. Those are not Developer ID
signatures or Apple notarization. pip creates CLI scripts during installation.

The qualified channel is an unpublished, offline pip installation on CPython 3.13 /
macOS ARM64. A wheel is not an app bundle; the current tests do not establish
Gatekeeper acceptance of a downloaded standalone product. Public macOS distribution
remains gated on a channel-specific signing review and actual downloaded-artifact
validation. No certificate or Apple account entitlement is assumed.

Apple's [packaging procedure](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution)
and [notarization procedure](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)
are the references for a future native distribution. ZIP containers cannot carry
Apple code signatures themselves. Sign applicable code before packaging; retain
upstream wheels unchanged for this pip channel. Re-signing a wheel's native code
changes its hashes and requires rebuilding its RECORD and all release manifests.
Do not equate detached manifest signatures with Developer ID or notarization.

## Preparation and production gates

1. Choose the actual native format and inventory every nested executable/library.
   On a disposable copy, sign nested code first using an explicitly authorized
   Developer ID Application identity. Example for a standalone executable:
   `codesign --sign "$IDENTITY" --options runtime --timestamp "$EXECUTABLE"`.
   Select hardened-runtime entitlements based on the actual product; do not disable
   library validation broadly to make a test pass. Verify using
   `codesign --verify --strict --verbose=2 "$EXECUTABLE"`.
2. For .pkg use a Developer ID Installer identity and verify using
   `pkgutil --check-signature "$PACKAGE"`. Build the final container only after
   signing its contents. Do not apply codesign to a ZIP or wheel.
3. Only after upload authorization, submit the container using
   `xcrun notarytool submit "$CONTAINER" --keychain-profile "$PROFILE" --wait --output-format json`.
   Keep credentials in an operator-managed profile, never source, argv passwords,
   release archives or logs. Save the submission ID and check status with
   `xcrun notarytool info "$SUBMISSION_ID" --keychain-profile "$PROFILE" --output-format json`.
   Retrieve the log for failures. Only an actual Accepted result establishes success.
4. Staple supported .app/.pkg/.dmg artifacts with `xcrun stapler staple "$ARTIFACT"`
   and validate with `xcrun stapler validate "$ARTIFACT"`. A ZIP has no staple target;
   staple a supported contained artifact and recreate the ZIP. Standalone command-line
   executables require their applicable distribution container; do not claim a
   standalone executable has a stapled ticket.
5. On a separate clean Mac, test the downloaded/quarantined artifact using Gatekeeper:
   `spctl --assess --type execute --verbose=4 "$APP"`, or type `install` for a .pkg.
   Also test actual install, execution and offline behavior. Local ad-hoc signature
   verification is only a tooling smoke check, not a successful Gatekeeper assessment.
6. Regenerate final file hashes after signing/stapling. These operations include
   timestamps and service tickets; byte reproducibility of unsigned payloads does
   not establish reproducibility of signed containers.

## Release integrity independent of Apple signing

`verify_release.py` verifies every ZIP manifest member, rejects unsafe paths and
extracts into a new directory. Obtain the expected archive SHA256 through an
independent trusted channel; a manifest inside an archive alone is not authenticity.
For an operator-authorized detached Ed25519 release signature:

```sh
openssl pkeyutl -sign -rawin -inkey /operator/managed/release-key.pem \
  -in release.zip -out release.zip.sig
python3 verify_release.py release.zip --signature release.zip.sig \
  --trusted-public-key /independently/trusted/release-public.pem --extract new-directory
```

To sign the manifest instead, use the same OpenSSL operation on `manifest.json`,
verify it before using its hashes, and bind the final archive hash separately.
The release key is separate from sandbox attestation keys. Production signing is
blocked until an authorized identity/trust channel is provided. Local disposable
signature controls are explicitly TEST ONLY and never production approval.
