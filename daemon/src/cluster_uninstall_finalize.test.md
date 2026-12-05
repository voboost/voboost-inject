# Cluster uninstall finalization recovery

An interruption in qconn, including a dropped established session, keeps the same signed uninstall transaction recoverable. A retry uses the retained journal and independently checks canonical paths. Only a fully framed remote ENOENT proves a path absent. Malformed protocol replies, invalid protected metadata, changed stage bytes, explicit paired credential/handshake failures, and invalid signed receipts are terminal.

An early launcher EOF in a plausible bounded signed reply can be retried without using the partial bytes as evidence. A staged artifact uses one private upload path per operation and resumes only when protected metadata and all existing bytes match. If a publish reply is lost, an exact canonical readback can admit the published bytes on retry. If cleanup loses its acknowledgement, completion still requires the previously verified and retained receipt plus independent proof that both the managed root and the stage are absent. An invalid cleanup acknowledgement cannot authorize completion.

The finalizer tests exercise real qconn codec errors from interrupted reads, writes, and launcher sessions. They also cover exact staged-file recovery, durable receipt retention before cleanup, absence checks after lost acknowledgement, and rejection of mismatched authority and bytes.
