# Terminal uninstall recovery

The authenticated uninstall watchdog checks the recovery tree and retires the private `cluster-install` handoff while it still owns the uninstall lease and the recovery init hook is intact. It does this only after verifying that the current uninstall has no remaining QNX recovery files. Its own transaction, journal and recovery state stay intact until final cleanup. An unexpected recovery member, an unsafe handoff directory or a mount boundary stops cleanup before the init hook is removed.

The host regression exercises real directory descriptors with the same recovery siblings as a completed Android/QNX installation. It checks handoff retirement, preservation of the uninstall journal and refusal to touch an unrelated path or a symlink target. The release e2e gate requires both Android reboots, completed QNX removal and independent absence checks.
