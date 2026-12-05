# Android signer authority

The unsigned Android build takes the existing Ed25519 public role keys, not an APK certificate. Product signing appends the exact DER signer certificate from the verified APK inside the Uninstall-role Ed25519 transcript. The native entry point authenticates that transcript before decoding the certificate; a missing or changed authority, wrong key, or wrong role stops execution.

Uninstall compares exact certificate bytes from the bounded v2/v3 Signing Block of the installed base APK. Only the canonical user-0 Package Manager path is accepted; the Android path is opened without following symlinks and must be protected by system ownership. A filesystem scan cannot replace that authority. The existing file bounds, single-link check, inode stamps, second Package Manager observation and version-guarded removal still apply. Reopening the named path also rejects replacement during a signer read. Android Package Manager owns APK signature admission; the bounded parser does not itself cryptographically verify the APK.

The uninstall host tests cover signed-certificate admission, substitution, malformed Signing Blocks, mutation and symlink/rename substitution. The product release checks independently use the pinned APK verifier and verify the role signature and certificate binding before accepting a closure.
