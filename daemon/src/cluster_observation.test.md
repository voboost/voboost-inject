# Cluster observation refresh

Issuing an Observe lease for an already confirmed configuration preserves the last accepted QNX observation during that lease. The observation revision, boot, daemon and target identities retain their previous values. The lease cannot serve as a new observation.

An expired lease or a reported transport failure withdraws the observation. Retries do not restore it. A new Android owner, a different desired configuration or an unconfirmed generation still requires a matching signed QNX receipt. An expiry changes the mailbox snapshot revision so that connected Settings instances receive the withdrawal.

If the courier closes the local socket before the daemon completes a Take reply, the daemon releases the lease associated with that reply. A new courier can request the pending command immediately. A failed reply to an optional Observe preserves the prior signed observation. A failed reply carrying a changed configuration preserves the pending command and still requires its signed QNX receipt. An obsolete reply can never release a newer lease.

`observation_refresh_keeps_the_accepted_snapshot_until_transport_fails` and `expired_observation_refresh_withdraws_the_snapshot_before_retry` exercise the mailbox take, status and failure paths. `new_android_owner_requires_fresh_correlated_native_receipt` covers restart and receipt correlation.

`undelivered_take_can_be_reissued_immediately_without_accepting_a_receipt` disconnects the actual Unix socket after a lease has been issued and checks the next Take and the last signed observation. `undelivered_desired_keeps_the_pending_command_for_a_new_courier` covers a changed configuration and verifies that only the lease is replaced.
