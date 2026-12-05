# Operator injection admission hold

`--request-injection-pause` and `--request-injection-resume` are operator commands of the installed product. They hold or release the admission of new injection and rebind workers. They never touch a running worker, a tracked endpoint, the saved plan or the installed files.

## Record

The resident owner (`voboost-daemon`) is the only writer of `run/injection-admission.json`: `{"schemaVersion":1,"paused":<bool>,"bootId":"<boot>","userRevision":<u64>}` as canonical compact JSON with mode `0600`, replaced atomically. Only the daemon CLI options reach the writer over the owner socket, and only the `Daemon` role is admitted for `SetInjectionAdmission`; the injection host role is refused. The request needs an installed product and a saved plan. `userRevision` records the saved user configuration revision at the moment of the decision; it is informational and never ends the hold. The record binds no producer process and has no time-to-live.

## Hold

While a canonical record of the running boot has `paused=true`, the resident admits no new injection or rebind worker and does not consume new target observations; the first scan after the release discovers targets normally. A record of another boot is ignored, so a reboot ends the hold. `install`, `update` and `restore` never rewrite the record: within one boot the hold survives them and is released only by an explicit resume.

A safety fence that closes a queue outranks the hold, and the queue stays closed after the hold is released. `reopen()` never lifts the hold. The single rebind of uninstall cache maintenance is explicit teardown and remains admitted under the hold; a closed queue still refuses it. An unreadable or noncanonical record does not prove a hold: the resident admits, logs the failure once and publishes `injectionAdmission: "open"`.

## Status and installed management

`status.json` carries `injectionAdmission` (`open` or `paused`) directly after `state`. A sound daemon publishes `state: "paused"` under a hold; a fault keeps its own state while the admission field stays explicit. `--inspect-installed` reports a hold as its own class `health: "paused"` with `recoveryStatus: "managed"` and `startupControlAvailable: true`. Any observed failure outranks the hold and is classified `degraded` or `unrecoverable` as before. The installed-management verifier rejects a state that contradicts `injectionAdmission` and rejects a failed, degraded, quarantined or unverified observation under a hold; `active` and `waiting` observations pass.

## Tests

`injection_admission_record_is_owner_written_private_and_bound_to_the_running_boot` and `injection_admission_requires_an_installed_product_and_a_saved_plan` in `owner/server.test.rs` cover the owner writer. `injection_admission_is_a_daemon_cli_command_without_producer_binding` in `owner/main.rs` covers the role whitelist, and the `cli` tests cover the exact options and receipt. `injection_admission.rs` in `shared` and `daemon` covers the canonical record and the trusted reader.

`admission_pause_rejects_new_workers_and_leaves_a_running_worker_alone`, `safety_fence_wins_over_the_pause_and_the_pause_survives_reopen` and `explicit_teardown_dispatch_ignores_only_the_operator_hold` in `injection_jobs.rs` cover the queue contract. `operator_pause_publishes_its_own_sound_state_and_keeps_a_running_worker` in `runtime.rs` applies the record to a real daemon loop and verifies the published status. `operator_hold_publishes_explicit_admission_without_touching_rows` in `status.rs` and the three `paused_*` tests plus `published_state_and_admission_field_must_agree` in `management.rs` cover the status contract and the health class.

The host tests supply the record directly. Delivery of the daemon CLI request under Android Enforcing, the resident reaction time and the behavior after a real reboot are not covered here.
