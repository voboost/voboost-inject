# QNX installation preparation recovery

One transaction owns one protected stage. After an interruption, the same transaction can reopen its staging directories and publish the preparation report. Any unexpected file, nonempty transfer directory, changed authority, or invalid committed report stops recovery and leaves the files intact.

The helper uses the native operation lock while inspecting or publishing the report. An interrupted atomic report write can be retired only if the protected temporary file contains a prefix of the exact report being published. A committed report is returned byte for byte after revalidating the protected paths and filesystem identity.

The bootstrap tests cover an interruption during directory creation, a partial report write, a foreign file, and replay of the committed report.

The Android client can resume an upload to the same protected path. The file must have the exact planned mode and its existing bytes must match the planned prefix before the client writes at that offset. A complete file is left untouched. The qconn tests cover exact replay, appending the missing suffix, and a mismatched prefix.

The resident Android service opens the protected handoff for the exact accepted install operation. It verifies the retained release and profile and commits the original Android pairing before touching the QNX filesystem. A signed, transaction-bound receipt is kept before the stage or helper is retired. A new process resumes from that receipt. A changed operation or pending removal cancels further writes.

Uninstall preparation admits the directory for its exact transaction alongside the fixed private `cluster-install` directory. A second transaction, an unexpected directory or file, and a symlink in place of the private directory prevent admission. The uninstall executor locates its own recovery directory through the existing operation descriptor. It verifies the prepared marker and acquires the operation lease before making changes.

Before initial-install admission, the desktop publishes one private pairing bundle in the sealed stage. A reconnect keeps a complete earlier bundle for the same stage. The desktop interface never reads that bundle back. Its post-admission path reads only protected completion evidence tied to the accepted Android transaction and signed product. It waits for the current QNX daemon confirmation and exposes no second installation path.
