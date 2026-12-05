# Product update and rollback

- One durable transaction owns activation. Retrying or restarting resumes its recorded phase. Completion requires the applicable readbacks for Android packages, native executables, and system files.
- A failed activation restores the previous complete product. For a mixed update, rollback waits until the previous APK is independently observed before publishing the previous product as active.
- After a late native rollback, a restart between the terminal WAL write and the operation projection may finish the publication and cleanup only if the live projection exactly matches the preceding reboot-required state.
- Explicit offline admission rejects a candidate with a lower Android `versionCode` before it creates a durable proposal. A signed candidate with changed APK bytes may use the same `versionCode`. Android still verifies the actual installation.

Run the named host tests in `product_candidate.rs` with `cargo test --release --locked -p voboost-daemon --bin voboost-inject 'product_candidate::tests::<name>' -- --exact`:

- `system_helper_waits_survive_restarts_and_accept_late_receipts` covers pending recovery, post-reboot verification and late receipts.
- `native_only_reboot_and_rollback_cuts_converge_old_or_new` covers interruptions at native activation and rollback phases.
- `late_commit_error_after_inventory_published_converges_through_rollback` verifies reboot authorization on the candidate boot, refusal after the boot changes, and recovery after the terminal WAL write. It verifies that recovery rejects a changed predecessor and, given the exact predecessor, restores the terminal projection and retains the rollback receipt.
- `mixed_system_rollback_waits_for_previous_apk_and_restores_the_complete_product` covers the previous APK readback and restored product.
- `offline_apk_admission_rejects_lower_version_before_operation_and_accepts_equal_version` exercises the signed offline entry point with changed APK bytes and matching SemVer. It checks rejection and absence of mutation records for the lower APK, and the existing Android installation phase for the equal APK.

The host tests exercise transaction recovery. Guest policy and actual reboots require emulator evidence.
