import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generate } from "./gen-policy-rules.ts";

const rules = generate(readFileSync(new URL("../selinux/voboost.te", import.meta.url), "utf8"));
function permissions(target: string, kind: string, source = "voboost"): Set<string> {
    const result = new Set<string>();
    for (const match of rules.matchAll(new RegExp(`\\{ "${source}", "${target}", "${kind}", (vr_perms_\\d+), \\d+ \\}`, "g"))) {
        const declaration = rules.match(new RegExp(`${match[1]}\\[\\] = \\{ ([^}]+) \\}`));
        for (const permission of declaration![1].matchAll(/"([^"]+)"/g)) result.add(permission[1]);
    }
    return result;
}
for (const label of ["default_prop", "system_prop"]) {
    assert.ok(permissions(label, "file").has("map"), `${label} property read requires mmap`);
}
assert.deepEqual([...permissions("dalvik_prop", "file")].sort(), ["getattr", "map", "open", "read"]);
assert.deepEqual([...permissions("voboost_tmpfs", "file")].sort(), ["getattr", "map", "read", "write"]);
assert.ok(rules.includes('{ "voboost", "tmpfs", "file", "voboost_tmpfs", 0 }'));
assert.equal(permissions("tmpfs", "file").size, 0, "ART cannot read or write generic tmpfs files");
assert.deepEqual([...permissions("qg_data_file", "dir")].sort(), ["getattr", "search"]);
assert.equal(permissions("qg_data_file", "file").size, 0, "OEM volumes share this label");
assert.deepEqual([...permissions("system_app_data_file", "dir")].sort(), ["getattr", "search"]);
assert.equal(permissions("system_app_data_file", "file").size, 0, "OEM package traversal grants no file access");
assert.deepEqual([...permissions("can_early_token_dir", "dir")].sort(), ["getattr", "search"]);
assert.deepEqual([...permissions("can_early_data_file", "file")].sort(), ["getattr", "lock", "map", "open", "read"]);
assert.deepEqual([...permissions("fwmarkd_socket", "sock_file")], ["write"]);
assert.deepEqual([...permissions("netd", "unix_stream_socket")], ["connectto"]);
assert.deepEqual([...permissions("voboost", "fd", "netd")], ["use"]);
assert.deepEqual([...permissions("voboost_cluster_socket", "tcp_socket", "netd")].sort(), ["getopt", "read", "setopt", "write"]);
assert.ok(permissions("voboost_cluster_socket", "tcp_socket").has("getattr"));
assert.equal(permissions("voboost", "tcp_socket", "netd").size, 0);
assert.equal(permissions("init", "tcp_socket", "netd").size, 0);
assert.ok(rules.includes('{ "voboost", "voboost", "tcp_socket", "voboost_cluster_socket", 0 }'));
assert.equal(permissions("netd", "fd").size, 0, "routing marks do not require access to netd descriptors");
assert.equal(permissions("dnsproxyd_socket", "sock_file").size, 0);
const can = permissions("self", "netlink_crypto_socket");
for (const permission of ["create", "bind", "read"]) assert.ok(can.has(permission), `OEM protocol 21 receiver requires ${permission}`);
for (const permission of ["write", "nlmsg_write"]) assert.ok(!can.has(permission), `passive CAN must not gain ${permission}`);
assert.ok(permissions("block_device", "dir").has("search"), "hardware coding probe must traverse /dev/block");
for (const permission of ["write", "ioctl"]) assert.ok(!permissions("block_device", "blk_file").has(permission), `coding probe must not gain block ${permission}`);

assert.deepEqual([...permissions("vdh_device", "blk_file")].sort(), ["getattr", "open", "read"], "exact OEM NV probe is read-only");
for (const target of ["block_device", "system_block_device", "boot_block_device", "modem_block_device", "persist_block_device", "misc_block_device", "gpt_block_device"]) {
    for (const permission of ["open", "read", "write", "ioctl"]) {
        assert.ok(!permissions(target, "blk_file").has(permission), `NV probe must not gain ${target}:${permission}`);
    }
}

const init = readFileSync(new URL("../config/voboost.rc", import.meta.url), "utf8");
for (const service of ["voboost-daemon", "voboost-inject"]) {
    const block = init.match(new RegExp(`^service ${service} [^\\n]+\\n((?:[ \\t]+[^\\n]*\\n)*)`, "m"));
    assert.ok(block, `missing ${service} init service`);
    assert.match(block[1], /^    group root readproc inet$/m, `Unexpected group list for ${service}`);
}

const updateHelper = init.match(/^service voboost-system-update [^\n]+\n((?:[ \t]+[^\n]*\n)*)/m);
assert.ok(updateHelper, "missing product-system helper");
assert.match(updateHelper[1], /^    group root readproc$/m);
assert.deepEqual([...permissions("voboost", "process", "voboost_restore")], ["getattr"]);
assert.doesNotMatch(updateHelper[1], /SYS_PTRACE/);
console.log("PASS native input policy and init inventory contract (host)");
