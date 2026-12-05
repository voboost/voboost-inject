# Runtime owner

## Purpose

Separate persistent runtime authority from injection and preserve captured user intent across process and transport failures.

## Requirements

### Requirement: A single daemon owns runtime storage

The voboost-daemon process SHALL exclusively serialize runtime state, configuration and canonical file-log mutations. The voboost-inject process SHALL manage target discovery, admission, injection and agent lifecycle through bounded authenticated daemon IPC without a local storage fallback. Shared code SHALL contain no runtime storage or file-log implementation. Offline product transactions SHALL acquire their operation authority and stop the runtime owner before changing its files.

#### Scenario: Inject is unavailable

- **WHEN** injection is unavailable or restarts
- **THEN** daemon state and native vehicle ownership remain independent and inject does not create a second file writer

#### Scenario: Daemon is unavailable

- **WHEN** a client cannot establish the current authenticated daemon session
- **THEN** its storage operation fails without silently writing a local copy

# Unverified: Runtime owner separation acceptance

### Requirement: Operator injection admission is an owner-written boot-bound record

The resident owner SHALL be the only writer of the canonical schema-1 record `run/injection-admission.json` with the exact fields `schemaVersion`, `paused`, `bootId` and `userRevision`, published atomically with mode `0600`. Only the signed `voboost-daemon` CLI options `--request-injection-pause` and `--request-injection-resume` SHALL request that write through the authenticated owner socket; every other role, including the injection host, SHALL be refused. The record SHALL NOT bind a producer process identity and SHALL NOT expire by time. While a record of the running boot has `paused=true`, the injection host SHALL admit no new injection or rebind worker, SHALL keep its running workers and tracked endpoints, and SHALL NOT consume new target observations. A record of another boot SHALL be ignored, so a reboot ends the hold. Product operations that close and reopen admission queues SHALL NOT lift the hold, and a safety fence SHALL keep a queue closed after the hold is released. The single rebind of uninstall cache maintenance SHALL remain admitted as explicit teardown. An unreadable or noncanonical record SHALL NOT prove a hold: it SHALL admit and SHALL be reported as an error.

#### Scenario: The daemon CLI writes and replaces the admission record

- **WHEN** the daemon CLI requests a pause and then a resume of an installed product with a saved plan
- **THEN** the owner writes the exact canonical `0600` record of the running boot and the saved user revision, leaves the saved plan and startup session unchanged, and refuses the request while no installed product or no plan exists

#### Scenario: Only the daemon role requests the admission record

- **WHEN** the injection host or any other non-daemon role sends `SetInjectionAdmission` over the owner socket
- **THEN** the owner refuses the command, and the daemon CLI accepts only the exact pause and resume options

#### Scenario: An admission record applies to its own boot only

- **WHEN** the resident reads an absent, resumed, foreign-boot or invalid record
- **THEN** only a canonical paused record of the running boot holds both admission queues, an invalid record is an error rather than a hold, and the published admission follows the queues that refuse work

#### Scenario: Fences and holds stay independent

- **WHEN** a safety fence or a product operation closes and reopens admission queues around an active or released hold
- **THEN** a fenced queue stays closed after the hold is lifted, the hold survives `reopen`, a running worker still completes, and the uninstall cache maintenance rebind is dispatched under the hold

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon server::tests::injection_admission_record_is_owner_written_private_and_bound_to_the_running_boot -- --exact

Gate contract: The owner writes the exact admission record.
Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenario `The daemon CLI writes and replaces the admission record`.
Preconditions: A host owner Store has an installed manifest, a saved plan with a non-zero user revision and the running boot initialized.
Observable result: The command writes the exact canonical `0600` record bound to the running boot, the resume replaces it with `paused=false`, a record of another boot is ignored, and the saved plan and startup session are unchanged.
Evidence boundary: Host owner Store and filesystem only; the daemon CLI process, socket admission and Android SELinux delivery are not exercised.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon server::tests::injection_admission_requires_an_installed_product_and_a_saved_plan -- --exact

Gate contract: An admission record needs an installed product and a saved plan.
Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenario `The daemon CLI writes and replaces the admission record`.
Preconditions: A host owner Store has no installed manifest, then a manifest without a plan, then both.
Observable result: Each request before both exist fails without creating a record, the first complete request creates it, and a foreign boot identity is refused without changing the record.
Evidence boundary: Host owner Store and filesystem only; no device or CLI process is involved.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon client_authorization_tests::injection_admission_is_a_daemon_cli_command_without_producer_binding -- --exact

Gate contract: Only the daemon role requests the admission record.
Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenario `Only the daemon role requests the admission record`.
Preconditions: The real owner role whitelist and the typed request decoder are exercised for both admission values.
Observable result: The daemon role is admitted, the injection host and every other role are refused, the command binds no producer incarnation, and the request decodes on the owner wire.
Evidence boundary: Host authorization functions only; peer signature verification and the framed socket exchange are separate gates.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon cli::tests::modes_are_exact_and_do_not_accept_injection_helpers -- --exact

Gate contract: The daemon CLI exposes exact pause and resume options.
Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenario `Only the daemon role requests the admission record`.
Preconditions: The daemon CLI argument parser receives the exact pause and resume options and malformed variants.
Observable result: Each exact option maps to one admission value and an argument or combined form is rejected.
Evidence boundary: Host argument parser only; the owner socket call is covered by the record gates.

# Gate: cargo test --manifest-path shared/Cargo.toml injection_admission::tests::record_is_canonical_and_bound_to_its_boot -- --exact

Gate contract: The record encoding is canonical and boot-bound.
Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenario `An admission record applies to its own boot only`.
Preconditions: A record is created for a pause and a resume of one boot.
Observable result: The encoding is the exact compact field order, the same bytes pause only their own boot, and a resumed record admits.
Evidence boundary: Host encoding only; no process reads the record here.

# Gate: cargo test --manifest-path shared/Cargo.toml injection_admission::tests::foreign_shape_unknown_field_and_noncanonical_bytes_fail_closed -- --exact

Gate contract: A foreign record never becomes a hold.
Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenario `An admission record applies to its own boot only`.
Preconditions: Records with a missing field, an unknown field, another field order, a final newline, an invalid boot identity and an excessive size are decoded.
Observable result: Every listed record and a noncanonical boot identity is rejected instead of pausing.
Evidence boundary: Host decoding only; filesystem trust is covered by the reader gate.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-inject injection_admission::tests::absent_foreign_boot_and_resumed_records_admit_new_work -- --exact

Gate contract: The resident reader admits without a hold of the running boot.
Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenario `An admission record applies to its own boot only`.
Preconditions: A trusted run directory has no record, then a paused record, then a resumed record of one boot.
Observable result: No record and a resumed record admit, the paused record holds its own boot and is ignored by another boot.
Evidence boundary: Host directory reads only; the production root zone and boot identity source are not exercised.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-inject injection_admission::tests::untrusted_or_noncanonical_record_is_an_error_not_a_hold -- --exact

Gate contract: An untrusted record is an error, not a hold.
Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenario `An admission record applies to its own boot only`.
Preconditions: The run directory holds an incomplete record, an oversized record, a record with a foreign mode and a symlink in place of the record.
Observable result: Each read fails instead of reporting a hold or an admission.
Evidence boundary: Host directory reads only; Android SELinux labels and ownership are separate evidence.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-inject injection_jobs::tests::admission_pause_rejects_new_workers_and_leaves_a_running_worker_alone -- --exact

Gate contract: A hold refuses only new workers.
Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenario `Fences and holds stay independent`.
Preconditions: One worker of a real job queue is blocked while the hold is activated.
Observable result: The blocked worker stays owned and finishes, a new dispatch is refused, and a released hold admits the next worker.
Evidence boundary: Host threads of the production queue only; no target process is injected.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-inject injection_jobs::tests::safety_fence_wins_over_the_pause_and_the_pause_survives_reopen -- --exact

Gate contract: Safety fences and operator holds are independent.
Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenario `Fences and holds stay independent`.
Preconditions: The production queue is closed and reopened with the hold active and released.
Observable result: A closed queue stays closed after the hold is lifted, the hold survives `reopen`, and only lifting the hold reopens admissions.
Evidence boundary: Host queue state only; the product operations that close and reopen queues are not executed.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-inject injection_jobs::tests::explicit_teardown_dispatch_ignores_only_the_operator_hold -- --exact

Gate contract: Uninstall cache maintenance remains admitted under a hold.
Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenario `Fences and holds stay independent`.
Preconditions: The rebind queue is under an operator hold and later closed.
Observable result: The teardown dispatch starts one worker under the hold and still refuses a closed queue, a duplicate PID and an invalid PID.
Evidence boundary: Host queue state only; the real rebind helper and uninstall preparation are separate evidence.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-inject runtime::parallel_tests::operator_pause_publishes_its_own_sound_state_and_keeps_a_running_worker -- --exact

Gate contract: The resident loop applies and lifts a hold.
Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenarios `An admission record applies to its own boot only`, `Fences and holds stay independent`.
Preconditions: A real daemon loop has a healthy status and one blocked injection worker.
Observable result: A paused record holds both queues and keeps the worker, a reopened queue stays held, an unreadable record admits and is reported once, and a released record admits the next worker.
Evidence boundary: Host daemon loop with the record supplied directly; the production record read and `/proc` scan are not exercised.

# Unverified: Operator injection admission live acceptance

### Requirement: Native agent execution preserves explicit user intent

The daemon SHALL discover native executors from the accepted generated agent catalog and registry without hardcoded vehicle-agent policies. Native agent executors SHALL cancel queued restoration from an older intent after a durable explicit OFF and SHALL emit commands only with current authority, verified preservation inputs and independent feedback handling. CAN echo SHALL NOT be accepted as ECU application.

#### Scenario: Explicit OFF overtakes old restoration

- **WHEN** OFF is committed before an older queued ON is emitted
- **THEN** the older ON loses emission authority and no UI checkbox is reverted

#### Scenario: A preservation input is unavailable

- **WHEN** a required adjacent CAN field has no valid source in the current epoch
- **THEN** the daemon reports unavailable input and does not substitute zero or emit a partial command

# Unverified: Early native vehicle acceptance

### Requirement: The daemon orders captured native-agent choices

The daemon SHALL serialize captured-choice ordering for registry-declared journals, validate the current boot and capture identity, and persist pending before native admission. Completing a capture SHALL require the latest identity and its canonical option value. Generic journal replacement SHALL NOT replace a registered captured-choice journal. Lost replies SHALL NOT cause the client to reconnect and replay the mutation. Native admission SHALL be revoked before uncertain reads or writes of a newly captured choice.

#### Scenario: Captured choices arrive out of order

- **WHEN** current-boot choices arrive with older or conflicting capture identities
- **THEN** the daemon retains the latest durable choice and distinguishes pending, committed and superseded admission

#### Scenario: Completion precedes canonical commit or belongs to an old choice

- **WHEN** completion has a different identity or its choice is not canonical
- **THEN** pending remains set and native admission remains fenced

#### Scenario: A captured-choice journal is unreadable

- **WHEN** a valid new choice encounters unsafe or unreadable journal storage
- **THEN** it fails without native admission or following a redirected journal path

#### Scenario: Generic journal mutation bypasses captured-choice ordering

- **WHEN** a generic compare-and-swap attempts to replace a registered captured-choice journal
- **THEN** it is rejected without changing the retained choice or its pending fence

#### Scenario: A prepare or finish reply is lost

- **WHEN** the owner commits prepare or finish but its reply is interrupted
- **THEN** the client reports unavailable without a second dispatch and the owner retains the committed phase

#### Scenario: A capture belongs to an unknown source, boot or future time

- **WHEN** captured input lacks the declared journal authority or current capture identity
- **THEN** it cannot publish a new captured choice

#### Scenario: A failed capture is followed by an unrelated refresh

- **WHEN** a newly captured choice cannot yet be persisted and another configuration refresh or older delivery follows
- **THEN** its process-local fence and latest ordering remain until durable recovery, without claiming survival of an unpersisted record across process replacement

#### Scenario: Recovery encounters a newer unconfirmed OFF

- **WHEN** an older pending ON and a newer unconfirmed OFF exist in the live owner
- **THEN** old completion cannot unfence the source and owner recovery durably completes the newer OFF

#### Scenario: A conflicting duplicate is followed by the legitimate choice

- **WHEN** an identical captured identity supplies a conflicting choice and the legitimate request is retried
- **THEN** the conflicting choice cannot poison process-local ordering or prevent recovery of the retained legitimate choice

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon server::intent::tests::prepare_persists_pending_before_admission_and_orders_captured_choices -- --exact
Gate contract: Daemon-owned captured-choice transaction.
Maps: Requirement `The daemon orders captured native-agent choices`; Scenario `Captured choices arrive out of order`.
Preconditions: A declared native source and generated VOBOOST_NATIVE_REGISTRY are configured; captures arrive newer, older and with conflicting equal identity. Native tests receive the existing generated agent registry through VOBOOST_NATIVE_REGISTRY.
Observable result: The latest pending WAL remains byte-identical after superseded or conflicting captures and admission is fenced.
Evidence boundary: Host real Store and filesystem; framed transport where named, with only peer admission bypassed. No CAN, Enforcing, reboot or vehicle application proof.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon server::intent::tests::finish_requires_current_canonical_choice_and_exact_captured_identity -- --exact
Gate contract: Daemon-owned captured-choice transaction.
Maps: Requirement `The daemon orders captured native-agent choices`; Scenario `Completion precedes canonical commit or belongs to an old choice`.
Preconditions: Prepare has persisted pending; completion is attempted before canonical commit and after a newer capture. Native tests receive the existing generated agent registry through VOBOOST_NATIVE_REGISTRY.
Observable result: Only exact current completion after canonical commit clears pending; stale completion preserves the newer WAL.
Evidence boundary: Host real Store and filesystem; framed transport where named, with only peer admission bypassed. No CAN, Enforcing, reboot or vehicle application proof.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon server::intent::tests::unreadable_journal_revokes_admission_before_any_new_capture_write -- --exact
Gate contract: Daemon-owned captured-choice transaction.
Maps: Requirement `The daemon orders captured native-agent choices`; Scenario `A captured-choice journal is unreadable`.
Preconditions: The native source is admitted and its state-directory path is replaced by a fixture symlink. Native tests receive the existing generated agent registry through VOBOOST_NATIVE_REGISTRY.
Observable result: Prepare reports unavailable and revokes admission without following the redirected store.
Evidence boundary: Host real Store and filesystem; framed transport where named, with only peer admission bypassed. No CAN, Enforcing, reboot or vehicle application proof.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon server::intent::tests::generic_journal_cannot_replace_a_declared_captured_choice -- --exact
Gate contract: Daemon-owned captured-choice transaction.
Maps: Requirement `The daemon orders captured native-agent choices`; Scenario `Generic journal mutation bypasses captured-choice ordering`.
Preconditions: A current pending OFF capture exists and a decoded generic journal replacement requests older committed ON. Native tests receive the existing generated agent registry through VOBOOST_NATIVE_REGISTRY.
Observable result: The dispatcher rejects the replacement and retains the exact pending WAL and fence.
Evidence boundary: Host real Store and filesystem; framed transport where named, with only peer admission bypassed. No CAN, Enforcing, reboot or vehicle application proof.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon composition::captured_choice_without_ack_keeps_owner_wal_and_never_reconnects -- --exact
Gate contract: Daemon-owned captured-choice transaction.
Maps: Requirement `The daemon orders captured native-agent choices`; Scenario `A prepare or finish reply is lost`.
Preconditions: The real framed owner and private Store receive each mutation once; the host relay drops the committed reply. Native tests receive the existing generated agent registry through VOBOOST_NATIVE_REGISTRY.
Observable result: The client returns unavailable after one connection; pending or completed WAL and canonical choice remain committed.
Evidence boundary: Host real Store and filesystem; framed transport where named, with only peer admission bypassed. No CAN, Enforcing, reboot or vehicle application proof.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon server::intent::tests::captured_authority_rejects_unknown_source_foreign_boot_and_future_time -- --exact
Gate contract: Daemon-owned captured-choice transaction.
Maps: Requirement `The daemon orders captured native-agent choices`; Scenario `A capture belongs to an unknown source, boot or future time`.
Preconditions: The generated native registry and current owner boot are established. Native tests receive the existing generated agent registry through VOBOOST_NATIVE_REGISTRY.
Observable result: Unknown source or key, foreign boot and future capture publish no journal.
Evidence boundary: Host real Store and filesystem; framed transport where named, with only peer admission bypassed. No CAN, Enforcing, reboot or vehicle application proof.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon server::intent::tests::failed_capture_remains_fenced_across_refresh_and_older_delivery -- --exact
Gate contract: Process-local captured-choice fencing.
Maps: Requirement `The daemon orders captured native-agent choices`; Scenario `A failed capture is followed by an unrelated refresh`.
Preconditions: An admitted source encounters a controlled temporary-file collision while capturing OFF. Generated VOBOOST_NATIVE_REGISTRY is configured.
Observable result: Repair and refresh do not restore admission, and an older ON cannot replace the process-local latest capture.
Evidence boundary: Host real Store and filesystem; a never-persisted capture is not proven durable across owner replacement, and no CAN action is exercised.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon server::intent::tests::recovery_resumes_newest_unconfirmed_off_without_finishing_an_older_on -- --exact
Gate contract: Process-local captured-choice fencing.
Maps: Requirement `The daemon orders captured native-agent choices`; Scenario `Recovery encounters a newer unconfirmed OFF`.
Preconditions: An earlier ON is pending and a newer OFF failed its first WAL write in the same live owner. Generated VOBOOST_NATIVE_REGISTRY is configured.
Observable result: Old completion remains blocked; recovery commits the newer OFF and its exact identity.
Evidence boundary: Host real Store and filesystem; a never-persisted capture is not proven durable across owner replacement, and no CAN action is exercised.

# Gate: cargo test --manifest-path daemon/Cargo.toml --bin voboost-daemon server::intent::tests::conflicting_duplicate_does_not_poison_legitimate_retry_or_recovery -- --exact
Gate contract: Conflicting duplicates do not poison captured-choice recovery.
Maps: Requirement `The daemon orders captured native-agent choices`; Scenario `A conflicting duplicate is followed by the legitimate choice`.
Preconditions: Generated VOBOOST_NATIVE_REGISTRY is configured and a legitimate OFF capture has a durable pending WAL.
Observable result: Conflicting ON is rejected, the legitimate retry succeeds and recovery commits the same OFF identity.
Evidence boundary: Host real Store and filesystem; no CAN or vehicle application is exercised.

### Requirement: Saved agent OFF immediately revokes native automation

A durable agent OFF SHALL cancel its native automation and revoke its admission immediately, independently of the installer lock or UI teardown acknowledgements. A later captured UI option SHALL NOT re-enable that agent. Original OEM user actions SHALL remain available while input observers are removed.

#### Scenario: UI teardown is still pending after OFF

- **WHEN** OFF is saved while target processes still carry their prior document generation
- **THEN** native admission is absent, old offered or running restoration cannot acquire emission authority, and completing UI cleanup cannot restore that authority

Host evidence: server/withdrawal.test.rs and the real offered/running command cancellation test. Emulator acceptance remains required.

## Unverified

### Unverified: Runtime owner separation acceptance

Maps: Requirement `A single daemon owns runtime storage`; Scenarios `Inject is unavailable`, `Daemon is unavailable`.
Unavailable observation: Complete packaged install/update/remove and independent daemon/inject restart in Android Enforcing.
Reason: The process, store, IPC and signing implementations have host checks, but the complete target lifecycle has not been accepted together.
Required environment or artifact: One packaged split-runtime candidate and a fresh owned Android Enforcing machine with independent process identity and storage observations.

### Unverified: Operator injection admission live acceptance

Maps: Requirement `Operator injection admission is an owner-written boot-bound record`; Scenarios `The daemon CLI writes and replaces the admission record`, `An admission record applies to its own boot only`.
Unavailable observation: The daemon CLI request reaching the owner socket under Android Enforcing, the resident reaction time to a written record and the record being ignored after a real reboot.
Reason: The owner writer, role whitelist and resident reader have host gates, but no packaged build has delivered the CLI request and observed the resident on a device.
Required environment or artifact: One signed candidate kit installed on an owned Android Enforcing machine with the packaged installer CLI and independent status and log observations.

### Unverified: Early native vehicle acceptance

Maps: Requirement `Native agent execution preserves explicit user intent`; Scenarios `Explicit OFF overtakes old restoration`, `A preservation input is unavailable`.
Unavailable observation: Early native CAN restoration and cancellation with source-valid preserved inputs and independent ECU feedback.
Reason: Production native Context, TX and Java ownership handover are not yet integrated and accepted on the target.
Required environment or artifact: Implemented native execution, an OEM-faithful CAN emulator, and physical START/wake to independent ECU-feedback measurements for the requested early-start timing.

