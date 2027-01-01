/* SPDX-License-Identifier: LGPL-2.1-or-later */

import assert from "node:assert/strict";
import test from "node:test";
import esbuild from "esbuild";

// Bundle backend modules in-memory with a minimal Cockpit gettext/format mock
async function loadBackend() {
    const mockCockpitPlugin = {
        name: "mock-cockpit",
        setup(build) {
            build.onResolve({ filter: /^cockpit$/ }, () => ({
                path: "cockpit",
                namespace: "mock-cockpit",
            }));
            build.onLoad({ filter: /.*/, namespace: "mock-cockpit" }, () => ({
                contents: `
                    export default {
                        gettext: s => s,
                        ngettext: (s, p, n) => n === 1 ? s : p,
                        format: (fmt, ...args) => String(fmt).replace(/\\$(\\d+)/g, (_, i) => String(args[Number(i)] ?? "")),
                        spawn: () => Promise.reject(new Error("spawn not mocked")),
                    };
                `,
            }));
        },
    };

    const result = await esbuild.build({
        stdin: {
            contents: `
                export * from "./src/backend/system.ts";
                export * from "./src/backend/firewall-types.ts";
                export * from "./src/backend/firewall-ufw.ts";
                export * from "./src/backend/firewall-iptables.ts";
                export * from "./src/backend/firewall-nftables.ts";
                export * from "./src/backend/firewall-firewalld.ts";
                export * from "./src/backend/fail2ban.ts";
                export * from "./src/backend/logs.ts";
            `,
            resolveDir: process.cwd(),
            loader: "ts",
        },
        bundle: true,
        format: "esm",
        platform: "node",
        write: false,
        plugins: [mockCockpitPlugin],
    });

    const code = result.outputFiles[0].text;
    const dataUrl = `data:text/javascript;base64,${Buffer.from(code).toString("base64")}`;
    return import(dataUrl);
}

const backend = await loadBackend();

test("parsePortSpec validates single ports, ranges, and normalizes colon/dash forms", () => {
    const single = backend.parsePortSpec("22");
    assert.equal(single.valid, true);
    assert.equal(single.isRange, false);
    assert.equal(single.colonForm, "22");
    assert.equal(single.dashForm, "22");

    const rangeDash = backend.parsePortSpec("8000-8080");
    assert.equal(rangeDash.valid, true);
    assert.equal(rangeDash.isRange, true);
    assert.equal(rangeDash.colonForm, "8000:8080");
    assert.equal(rangeDash.dashForm, "8000-8080");

    const rangeColon = backend.parsePortSpec("6000:6010");
    assert.equal(rangeColon.valid, true);
    assert.equal(rangeColon.colonForm, "6000:6010");
    assert.equal(rangeColon.dashForm, "6000-6010");

    assert.equal(backend.parsePortSpec("0").valid, false);
    assert.equal(backend.parsePortSpec("65536").valid, false);
    assert.equal(backend.parsePortSpec("9000-8000").valid, false);
    assert.equal(backend.parsePortSpec("80-80").valid, false);
    assert.equal(backend.parsePortSpec("abc").valid, false);
});

test("validateSourceAddress checks IPv4, IPv6, CIDR bounds, and family restrictions", () => {
    assert.deepEqual(backend.validateSourceAddress("", "any"), { valid: true, normalized: "" });

    const v4 = backend.validateSourceAddress("192.0.2.0/24", "ipv4");
    assert.equal(v4.valid, true);
    assert.equal(v4.family, "ipv4");

    const v6 = backend.validateSourceAddress("2001:db8::/32", "ipv6");
    assert.equal(v6.valid, true);
    assert.equal(v6.family, "ipv6");

    // Family mismatch rejected
    assert.equal(backend.validateSourceAddress("2001:db8::1", "ipv4").valid, false);
    assert.equal(backend.validateSourceAddress("192.0.2.1", "ipv6").valid, false);

    // Invalid CIDR prefix rejected
    assert.equal(backend.validateSourceAddress("192.0.2.0/33", "any").valid, false);
    assert.equal(backend.validateSourceAddress("2001:db8::/129", "any").valid, false);

    // Single IP without CIDR (Fail2Ban)
    assert.equal(backend.validateSourceAddress("203.0.113.5", "any", false).valid, true);
    assert.equal(backend.validateSourceAddress("203.0.113.0/24", "any", false).valid, false);
});

test("UFW parser handles IPv4, IPv6, comments, LIMIT, and OUT rules", () => {
    const verbose = [
        "Status: active",
        "Logging: on (low)",
        "Default: deny (incoming), allow (outgoing), disabled (routed)",
        "New profiles: skip",
    ].join("\n");
    const numbered = [
        "Status: active",
        "",
        "     To                         Action      From",
        "     --                         ------      ----",
        "[ 1] 22/tcp                     LIMIT IN    Anywhere                   # SSH rate limit",
        "[ 2] 80,443/tcp                 ALLOW IN    192.168.1.0/24",
        "[ 3] 22/tcp (v6)                ALLOW IN    Anywhere (v6)",
        "[ 4] 25/tcp                     DENY OUT    Anywhere",
    ].join("\n");

    const parsed = backend.parseUfwStatus(numbered, verbose);
    assert.equal(parsed.active, true);
    assert.equal(parsed.tone, "success");
    assert.equal(parsed.rows.length, 4);
    assert.equal(parsed.rows[0].cells[2].text, "LIMIT");
    assert.equal(parsed.rows[0].expandedDetails[0][1], "SSH rate limit");
    assert.equal(parsed.rows[2].cells[1].text, "22/tcp (v6)");
    assert.equal(parsed.rows[3].cells[3].text, "OUT");

    // Port range normalized to colon form for UFW
    const ctx = { read: async () => ({ ok: true, output: "" }), tool: () => "/usr/sbin/ufw" };
    const plan = backend.ufwBackend.buildAddRule(ctx, {
        action: "allow",
        direction: "in",
        port: "8000-8080",
        protocol: "tcp",
        source: "10.0.0.0/8",
        comment: "app range",
    });
    assert.deepEqual(plan.steps[0].args, [
        "/usr/sbin/ufw", "allow", "from", "10.0.0.0/8", "to", "any",
        "port", "8000:8080", "proto", "tcp", "comment", "app range",
    ]);
});

test("iptables parser protects Docker chains, detects unfiltered INPUT, and splits quoted specs", () => {
    const output = [
        "-P INPUT ACCEPT",
        "-P FORWARD DROP",
        "-P OUTPUT ACCEPT",
        "-N DOCKER",
        '-A DOCKER -d 172.17.0.2/32 -p tcp -m comment --comment "web app" -m tcp --dport 80 -j ACCEPT',
    ].join("\n");

    const persist = backend.parsePersistenceReport(
        "MECHANISM=iptables-save\nFILE=/etc/iptables/rules.v4\nSAVE=pending\nBOOT=disabled\nFOREIGN=docker"
    );
    const parsed = backend.parseIptablesRuleset(output, persist, { manager: "ufw" });

    assert.equal(parsed.active, false);
    assert.equal(parsed.tone, "warning");
    assert.equal(parsed.manager, "ufw");
    assert.equal(parsed.rows.length, 1);
    assert.equal(parsed.rows[0].deleteSpec.disabled, true);
    assert.ok(parsed.rows[0].deleteSpec.tokens.includes("web app"));
    assert.ok(parsed.notices.some(n => n.id === "iptables-manager"));
    assert.ok(parsed.notices.some(n => n.id === "iptables-unfiltered"));
    assert.ok(parsed.notices.some(n => n.id === "iptables-no-boot-loader"));
    assert.ok(parsed.details.some(([label, val]) => label === "Docker chains" && val.includes("DOCKER")));
    // DOCKER chain excluded from insert options
    assert.equal(parsed.chains.some(c => c.value === "DOCKER"), false);
});

test("nftables parser blocks foreign tables and enforces declared-table + service safety", () => {
    const ruleset = [
        "# Warning: table ip filter is managed by iptables-nft, do not touch!",
        "table ip filter {",
        "\tchain INPUT {",
        "\t\ttype filter hook input priority filter; policy accept;",
        "\t\ttcp dport 22 accept # handle 4",
        "\t}",
        "}",
        "table inet custom {",
        "\tchain input {",
        "\t\ttype filter hook input priority 0; policy drop;",
        "\t\ttcp dport 443 accept # handle 9",
        "\t}",
        "}",
    ].join("\n");

    // Case 1: nftables.service disabled -> everything read-only
    const disabledPersist = backend.parsePersistenceReport(
        "MECHANISM=nftables.service\nFILE=/etc/nftables.conf\nSAVE=pending\nBOOT=disabled\nFLUSH=ruleset\nTABLES=inet custom,"
    );
    const ro = backend.parseNftablesRuleset(ruleset, disabledPersist);
    assert.equal(ro.readOnly, true);
    assert.equal(ro.persist.blocked, true);
    assert.ok(ro.rows.every(r => r.deleteSpec.disabled === true));
    assert.ok(ro.notices.some(n => n.id === "nft-flush-ruleset"));
    assert.ok(ro.notices.some(n => n.id === "nft-foreign-tables"));

    // Case 2: nftables.service enabled -> ONLY declared non-foreign table is editable, foreign table stays locked!
    const enabledPersist = backend.parsePersistenceReport(
        "MECHANISM=nftables.service\nFILE=/etc/nftables.conf\nSAVE=saved\nBOOT=enabled\nFLUSH=none\nTABLES=inet custom,"
    );
    const mixed = backend.parseNftablesRuleset(ruleset, enabledPersist);
    assert.equal(mixed.readOnly, false);
    assert.equal(mixed.chains.length, 1);
    assert.equal(mixed.chains[0].value, "inet custom/input");
    assert.equal(mixed.rows[0].deleteSpec.disabled, true);   // ip filter/INPUT (foreign)
    assert.equal(mixed.rows[1].deleteSpec.disabled, false);  // inet custom/input (declared)

    // Port range normalized to dash form for nftables
    const ctx = { read: async () => ({ ok: true, output: "" }), tool: () => "/usr/sbin/nft" };
    const plan = backend.nftablesBackend.buildAddRule(ctx, {
        chain: "inet custom/input",
        action: "accept",
        port: "8000:8080",
        protocol: "tcp",
        source: "2001:db8::/32",
    });
    assert.deepEqual(plan.steps[0].args, [
        "/usr/sbin/nft", "add", "rule", "inet", "custom", "input",
        "ip6", "saddr", "2001:db8::/32", "tcp", "dport", "8000-8080", "accept",
    ]);
});

test("firewalld parser distinguishes runtime-only, permanent-only, and runtime+permanent entries", () => {
    const runtimeOutput = [
        "public (active)",
        "  target: default",
        "  interfaces: eth0",
        "  services: cockpit dhcpv6-client ssh",
        "  ports: 8080/tcp",
        "  rich rules:",
        '    rule family="ipv4" source address="10.0.0.0/8" port port="5432" protocol="tcp" accept',
    ].join("\n");

    const permanentOutput = [
        "public",
        "  target: default",
        "  services: cockpit dhcpv6-client ssh https",
        "  ports:",
        "  rich rules:",
        '    rule family="ipv4" source address="10.0.0.0/8" port port="5432" protocol="tcp" accept',
    ].join("\n");

    const parsed = backend.parseFirewalldStatus({
        stateOutput: "running",
        stateOk: true,
        defaultZone: "public",
        zones: ["public", "dmz", "drop"],
        runtimeOutput,
        runtimeOk: true,
        permanentOutput,
        permanentOk: true,
    });

    assert.equal(parsed.active, true);
    assert.equal(parsed.persist.state, "pending");
    assert.ok(parsed.notices.some(n => n.id === "fwd-runtime-only"));
    assert.ok(parsed.notices.some(n => n.id === "fwd-permanent-only"));

    const portRow = parsed.rows.find(r => r.cells[1].text === "8080/tcp");
    assert.equal(portRow.cells[2].text, "Runtime only");
    assert.equal(portRow.cells[2].persistenceScope, "runtime");
    assert.equal(portRow.deleteSpec.inRuntime, true);
    assert.equal(portRow.deleteSpec.inPermanent, false);

    const httpsRow = parsed.rows.find(r => r.cells[1].text === "https");
    assert.equal(httpsRow.cells[2].text, "Permanent only");
    assert.equal(httpsRow.cells[2].persistenceScope, "permanent");
    assert.equal(httpsRow.deleteSpec.inRuntime, false);
    assert.equal(httpsRow.deleteSpec.inPermanent, true);

    // Port range normalized to dash form for firewalld
    const ctx = { read: async () => ({ ok: true, output: "" }), tool: () => "/usr/bin/firewall-cmd" };
    const plan = backend.firewalldBackend.buildAddRule(ctx, {
        mode: "port",
        action: "accept",
        port: "9000:9010",
        protocol: "udp",
        zone: "public",
    });
    assert.deepEqual(plan.steps[0].args, ["/usr/bin/firewall-cmd", "--zone=public", "--add-port=9000-9010/udp"]);
    assert.deepEqual(plan.steps[1].args, ["/usr/bin/firewall-cmd", "--zone=public", "--permanent", "--add-port=9000-9010/udp"]);
});

test("Fail2Ban parsers extract jails, counts, files, banned IPs, and durations", () => {
    const statusOut = "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, nginx-http-auth\n";
    assert.deepEqual(backend.parseFail2BanStatusOutput(statusOut), {
        jailCount: 2,
        jailNames: ["sshd", "nginx-http-auth"],
    });

    const jailOut = [
        "Status for the jail: sshd",
        "|- Filter",
        "|  |- Currently failed:\t4",
        "|  |- Total failed:\t128",
        "|  `- File list:\t/var/log/auth.log",
        "`- Actions",
        "   |- Currently banned:\t2",
        "   |- Total banned:\t19",
        "   `- Banned IP list:\t203.0.113.5 198.51.100.42",
    ].join("\n");

    const jail = backend.parseFail2BanJailOutput(jailOut, "sshd");
    assert.equal(jail.name, "sshd");
    assert.equal(jail.currentlyFailed, 4);
    assert.equal(jail.totalFailed, 128);
    assert.equal(jail.currentlyBanned, 2);
    assert.equal(jail.totalBanned, 19);
    assert.deepEqual(jail.fileList, ["/var/log/auth.log"]);
    assert.deepEqual(jail.bannedIps, ["203.0.113.5", "198.51.100.42"]);

    assert.equal(backend.formatDurationSeconds("0"), "0 seconds");
    assert.equal(backend.formatDurationSeconds("3600"), "1 hour");
    assert.equal(backend.formatDurationSeconds("600"), "10 minutes");
    assert.equal(backend.formatDurationSeconds("-1"), "Permanent");
});

test("Security log matcher accurately separates UFW, iptables, and non-firewall kernel messages", () => {
    const ufwSource = backend.getSecurityLogSource("ufw");
    const iptSource = backend.getSecurityLogSource("iptables");
    const allSource = backend.getSecurityLogSource("all");

    const ufwEntry = { _TRANSPORT: "kernel", MESSAGE: "[UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.2 PROTO=TCP DPT=22" };
    const iptEntry = { _TRANSPORT: "kernel", MESSAGE: "IN=eth0 OUT= SRC=198.51.100.7 DST=10.0.0.2 PROTO=TCP SPT=51234 DPT=443" };
    const usbEntry = { _TRANSPORT: "kernel", MESSAGE: "usb 1-1: new high-speed USB device number 2" };
    const f2bEntry = { _SYSTEMD_UNIT: "fail2ban.service", MESSAGE: "[sshd] Ban 203.0.113.5" };

    assert.equal(backend.entryMatchesSecurityLogSource(ufwEntry, ufwSource), true);
    assert.equal(backend.entryMatchesSecurityLogSource(ufwEntry, iptSource), false);
    assert.equal(backend.entryMatchesSecurityLogSource(iptEntry, iptSource), true);
    assert.equal(backend.entryMatchesSecurityLogSource(iptEntry, ufwSource), false);
    assert.equal(backend.entryMatchesSecurityLogSource(usbEntry, allSource), false);
    assert.equal(backend.entryMatchesSecurityLogSource(f2bEntry, allSource), true);
});

function nftInputTable(table, policy, flags = "") {
    return [
        `table ${table} {`,
        ...(flags ? [`\tflags ${flags}`] : []),
        "\tchain inbound {",
        "\t\ttype filter hook input priority filter;" + (policy ? ` policy ${policy};` : ""),
        "\t}",
        "}",
    ].join("\n");
}

function parseNftInputs(...tables) {
    const persist = backend.parsePersistenceReport(
        "MECHANISM=nftables.service\nFILE=/etc/nftables.conf\nSAVE=saved\nBOOT=enabled\nFLUSH=none"
    );
    return backend.parseNftablesRuleset(tables.join("\n"), persist);
}

test("nftables reports separate IPv4 and IPv6 input defaults in either table order", () => {
    const v4 = nftInputTable("ip four", "drop");
    const v6 = nftInputTable("ip6 six", "accept");
    for (const tables of [[v4, v6], [v6, v4]]) {
        const parsed = parseNftInputs(...tables);
        assert.equal(parsed.statusText, "Input defaults: IPv4 DROP, IPv6 ACCEPT");
        assert.ok(parsed.notices.some(n => n.id === "nft-input-policy"));
    }
});

test("nftables applies inet to both families and DROP takes precedence per family", () => {
    const shared = nftInputTable("inet shared", "accept");
    const v6 = nftInputTable("ip6 six", "drop");
    assert.equal(parseNftInputs(shared, v6).statusText, "Input defaults: IPv4 ACCEPT, IPv6 DROP");
    assert.equal(parseNftInputs(v6, shared).statusText, "Input defaults: IPv4 ACCEPT, IPv6 DROP");

    const parsed = parseNftInputs(shared, nftInputTable("inet firewall", "drop"));
    assert.equal(parsed.statusText, "Input defaults: IPv4 DROP, IPv6 DROP");
    assert.equal(parsed.notices.some(n => n.id === "nft-input-policy"), false);
});

test("nftables distinguishes a missing family and an unknown policy from ACCEPT", () => {
    const v4 = nftInputTable("ip four", "accept");
    assert.equal(parseNftInputs(v4).statusText, "Input defaults: IPv4 ACCEPT, IPv6 unknown");
    const shared = nftInputTable("inet shared", "accept");
    for (const policy of ["", "unexpected"]) {
        const extra = nftInputTable("ip four", policy);
        assert.equal(parseNftInputs(shared, extra).statusText, "Input defaults: IPv4 unknown, IPv6 ACCEPT");
    }
});

test("nftables ignores other hooks, chain types and non-IP families for input defaults", () => {
    const output = nftInputTable("inet example", "drop");
    const parsed = parseNftInputs(
        output.replace("hook input", "hook forward"),
        nftInputTable("ip custom", "drop").replace("type filter", "type nat"),
        nftInputTable("bridge network", "drop")
    );
    assert.equal(parsed.statusText, "Input defaults: IPv4 unknown, IPv6 unknown");
    assert.ok(parsed.notices.some(n => n.id === "nft-no-input-hook"));
});

test("nftables excludes dormant tables even when other flags are present", () => {
    const active = nftInputTable("ip four", "accept");
    for (const flags of ["dormant", "owner,dormant", "dormant, owner"]) {
        const inactive = nftInputTable("inet sleeping", "drop", flags);
        const parsed = parseNftInputs(inactive, active);
        assert.equal(parsed.statusText, "Input defaults: IPv4 ACCEPT, IPv6 unknown");
        assert.ok(parsed.notices.some(n => n.id === "nft-input-policy"));
    }
});

test("nftables ignores policy-like text in comments and lists dormant tables separately", () => {
    const active = nftInputTable("inet regular", "accept")
        .replace("policy accept;", 'policy accept;\n\t\tcomment "type filter hook input priority 0; policy drop;"');
    const sleeping = nftInputTable("inet sleeping", "drop", "dormant");
    const result = parseNftInputs(sleeping, active);
    assert.equal(result.statusText, "Input defaults: IPv4 ACCEPT, IPv6 ACCEPT");
    assert.equal(result.active, false);
    assert.doesNotMatch(result.policySummary, /sleeping/);
    assert.equal(Object.fromEntries(result.details)["Dormant tables"], "inet sleeping");
});

function serviceOutput(name, state, executable, args = "") {
    return [
        "Id=" + name,
        "LoadState=loaded",
        "UnitFileState=" + state,
        "ExecStart={ path=" + executable + " ; argv[]=" + executable + args + " ; ignore_errors=no ; }",
    ].join("\n");
}

// The standard unit and candidate services must only use the unprivileged reader.
function nftContext(readUnit) {
    return {
        tool: () => "nft",
        readUnit,
        read: async args => {
            if (args[0] === "nft")
                return { ok: true, output: nftInputTable("inet test", "drop") };
            assert.equal(args[0], "sh");
            assert.doesNotMatch(args[2], /systemctl/);
            return { ok: true, output: "SAVE=pending\nTABLES=inet test,\nFILE=/etc/nftables.conf" };
        },
    };
}

test("nftables distinguishes direct loads, possible wrappers, and enabled units without granting edits", async () => {
    const calls = [];
    const ctx = nftContext(async args => {
        calls.push(args);
        assert.equal(args[0], "systemctl");
        if (args[1] === "list-unit-files") {
            assert.deepEqual(args.slice(args.indexOf("--") + 1), ["*nft*.service", "*firewall*.service", "*netfilter*.service"]);
            return { ok: true, output: [
                "nftables.service disabled",
                "nft-direct.service enabled",
                "nft-other.service disabled",
                "nft-read.service enabled",
                "nft-hidden.service masked",
                "nft-link.service alias",
                "nft-templ@.service disabled",
                "unrelated.service enabled",
            ].join("\n") };
        }
        assert.equal(args[1], "show");
        if (args.includes("nftables.service"))
            return { ok: true, output: "LoadState=loaded\nUnitFileState=disabled" };
        assert.deepEqual(args.slice(args.indexOf("--") + 1), ["nft-direct.service", "nft-other.service", "nft-read.service"]);
        return { ok: true, output: [
            serviceOutput("nft-direct.service", "enabled", "/usr/sbin/nft", " -f /etc/example.conf"),
            serviceOutput("nft-other.service", "disabled", "/usr/bin/firewall-restore.sh", " --private"),
            serviceOutput("nft-read.service", "enabled", "/usr/sbin/nft", " list ruleset"),
        ].join("\n\n") };
    });
    const parsed = await backend.nftablesBackend.read(ctx);
    const details = Object.fromEntries(parsed.details);
    assert.equal(parsed.readOnly, true);
    assert.equal(parsed.chains.length, 0);
    assert.equal(parsed.persist.state, "unknown");
    assert.equal(parsed.persist.file, "");
    assert.equal(parsed.notices.some(n => n.action === "persist"), false);
    assert.equal(details["Standard loader"], "nftables.service (disabled)");
    assert.match(details["Possible alternative loaders"], /nft-direct.service \(enabled\) — Direct nft file load/);
    assert.match(details["Possible alternative loaders"], /nft-other.service \(disabled\) — Possible wrapper/);
    assert.doesNotMatch(details["Possible alternative loaders"], /read\.service|example\.conf|private/);
    assert.equal(details["Enabled loader candidates"], "nft-direct.service");
    assert.equal(details["Verified after reboot"], "Not verified");
    await backend.nftablesBackend.read(ctx);
    assert.equal(calls.filter(args => args[1] === "list-unit-files").length, 1);
    assert.equal(calls.filter(args => args.includes("nftables.service")).length, 2);
});

test("nftables keeps standard service checks independent of alternative loader discovery", async () => {
    for (const state of ["enabled", "enabled-runtime", "static", "disabled", ""]) {
        const ctx = nftContext(async args => {
            if (args.includes("nftables.service") && state)
                return { ok: true, output: "LoadState=loaded\nUnitFileState=" + state };
            assert.notEqual(state, "enabled", "an enabled standard unit must skip discovery");
            return { ok: false, output: "" };
        });
        const parsed = await backend.nftablesBackend.read(ctx);
        const details = Object.fromEntries(parsed.details);
        const managed = state === "enabled";
        assert.equal(parsed.readOnly, !managed);
        assert.equal(parsed.persist.state, managed ? "pending" : "unknown");
        assert.equal(parsed.notices.some(n => n.action === "persist"), managed);
        if (managed) {
            assert.equal(details["Possible alternative loaders"], "Not checked");
            assert.equal(details["Enabled loader candidates"], "nftables.service");
        } else {
            assert.match(details["Possible alternative loaders"], /inspection incomplete/);
            assert.match(details["Enabled loader candidates"], /inspection incomplete/);
        }
        assert.equal(details["Verified after reboot"], "Not verified");
        if (!state)
            assert.match(details["Standard loader"], /Unknown/);
    }
});

test("nftables retains a detected candidate if part of the service inspection fails", async () => {
    const ctx = nftContext(async args => {
        if (args.includes("nftables.service"))
            return { ok: true, output: "LoadState=loaded\nUnitFileState=disabled" };
        if (args[1] === "list-unit-files")
            return { ok: true, output: "nft-one.service enabled\nnft-two.service enabled" };
        return { ok: true, output: serviceOutput("nft-one.service", "enabled", "/sbin/nft", " --file=/etc/rules") };
    });
    const parsed = await backend.nftablesBackend.read(ctx);
    const details = Object.fromEntries(parsed.details);
    assert.equal(details["Enabled loader candidates"], "nft-one.service, Service inspection incomplete");
    assert.equal(parsed.readOnly, true);
    assert.equal(parsed.persist.state, "unknown");
});

test("nftables reports no matches without making claims about reboot behavior", async () => {
    const ctx = nftContext(async args => {
        if (args.includes("nftables.service"))
            return { ok: true, output: "LoadState=loaded\nUnitFileState=disabled" };
        if (args[1] === "list-unit-files")
            return { ok: true, output: "nft-other.service enabled" };
        return { ok: true, output: serviceOutput("nft-other.service", "enabled", "/usr/bin/other") };
    });
    const parsed = await backend.nftablesBackend.read(ctx);
    const details = Object.fromEntries(parsed.details);
    assert.equal(details["Possible alternative loaders"], "No match among nft, firewall or netfilter service names");
    assert.equal(details["Enabled loader candidates"], "No persistently enabled loader identified");
    assert.equal(details["Verified after reboot"], "Not verified");
});

test("nftables bounds service batches and keeps partial results when a batch fails", async () => {
    const sizes = [];
    const ctx = nftContext(async args => {
        if (args.includes("nftables.service"))
            return { ok: true, output: "LoadState=loaded\nUnitFileState=disabled" };
        if (args[1] === "list-unit-files") {
            const units = Array.from({ length: 65 }, (_, i) => "nft-unit" + i + ".service enabled");
            return { ok: true, output: units.join("\n") };
        }
        const names = args.slice(args.indexOf("--") + 1);
        sizes.push(names.length);
        if (sizes.length === 1)
            return { ok: false, output: "" };
        return { ok: true, output: serviceOutput(names[0], "enabled", "/sbin/nft", " --file /etc/custom.nft") };
    });
    const parsed = await backend.nftablesBackend.read(ctx);
    assert.deepEqual(sizes, [64, 1]);
    assert.equal(Object.fromEntries(parsed.details)["Enabled loader candidates"], "nft-unit64.service, Service inspection incomplete");
});

test("nftables does not scan alternative services if the ruleset cannot be read", async () => {
    const ctx = nftContext(async args => {
        assert.equal(args[1], "show");
        assert.ok(args.includes("nftables.service"));
        return { ok: true, output: "LoadState=loaded\nUnitFileState=enabled" };
    });
    ctx.read = async () => ({ ok: false, output: "Permission denied" });
    const parsed = await backend.nftablesBackend.read(ctx);
    assert.equal(parsed.kind, "permission");
});

test("nftables checks every ExecStart line of a oneshot loader in either order", async () => {
    const direct = serviceOutput("nexus-firewall.service", "enabled", "/sbin/nft", " -f /etc/example.nft");
    const other = serviceOutput("nexus-firewall.service", "enabled", "/bin/true");
    for (const [first, second] of [[direct, other], [other, direct]]) {
        const ctx = nftContext(async args => {
            if (args.includes("nftables.service"))
                return { ok: true, output: "LoadState=loaded\nUnitFileState=disabled" };
            if (args[1] === "list-unit-files")
                return { ok: true, output: "nexus-firewall.service enabled" };
            return { ok: true, output: first + "\n" + second.slice(second.indexOf("ExecStart=")) };
        });
        const parsed = await backend.nftablesBackend.read(ctx);
        const details = Object.fromEntries(parsed.details);
        assert.equal(details["Enabled loader candidates"], "nexus-firewall.service");
        assert.match(details["Possible alternative loaders"], /Direct nft file load/);
    }
});

test("nftables only offers rule actions with confirmed current, writable state", () => {
    const canEdit = (result, writable = true, loading = false) =>
        backend.canEditFirewallRules("nftables", result, writable, loading);
    const persist = backend.parsePersistenceReport("SAVE=pending\nBOOT=enabled\nTABLES=inet test,");
    const editable = backend.parseNftablesRuleset(nftInputTable("inet test", "drop"), persist);
    assert.equal(canEdit(editable), true);
    assert.equal(canEdit(editable, false), false);
    assert.equal(canEdit(editable, true, true), false);
    for (const value of [null, { kind: "permission" }, { kind: "error" }, { ...editable, readOnly: true },
        { ...editable, chains: [] }, { ...editable, serviceUnit: "other.service" },
        { ...editable, persist: { ...persist, loadedAtBoot: false } },
        { ...editable, persist: { ...persist, state: "unknown" } }])
        assert.equal(canEdit(value), false);
});
