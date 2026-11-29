"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { test } = require("node:test");

function app() {
    const context = vm.createContext({
        cockpit: {
            gettext: text => text,
            format: (text, ...args) => text.replace(/\$(\d+)/g, (_, index) => args[index]),
        },
        document: { addEventListener() {} },
    });
    vm.runInContext(fs.readFileSync("src/index.js", "utf8"), context);
    return context;
}

function command(path, args = "") {
    return `{ path=${path} ; argv[]=${path} ${args} ; ignore_errors=no ; start_time=[n/a] ; }`;
}

function service(id, start, fileState) {
    return `Id=${id}\nLoadState=loaded\nUnitFileState=${fileState}\nExecStart=${start}`;
}

test("direct nft loader, wrapper hints and unrelated commands are distinguished", () => {
    const { loaderEvidence } = app();
    for (const args of ["-f /etc/site.nft", "--file /etc/rules", "--file=/etc/site"])
        assert.equal(loaderEvidence(command("/usr/sbin/nft", args)), "ExecStart uses nft -f");
    assert.match(loaderEvidence(command("/opt/site/restore-firewall.sh")), /Possible loader/);
    for (const [exe, args] of [["nft", "-c -f /etc/check"], ["nft", "list ruleset"],
        ["nft", "--file=/etc/check --check"], ["echo", "nft -f /etc/test"], ["firewall-monitor", ""]])
        assert.equal(loaderEvidence(command("/usr/bin/" + exe, args)), "");
    const multiple = command("/sbin/site-firewall-load") + " ; " + command("/usr/sbin/nft", "-f /etc/rules");
    assert.equal(loaderEvidence(multiple), "ExecStart uses nft -f");
});

test("show effective commands for concrete installed units regardless of their preset", async () => {
    const api = app();
    const units = [
        service("nexus-firewall.service", command("/usr/local/sbin/nexus-firewall-load"), "enabled"),
        service("plain.service", command("/usr/sbin/nft", "-f /etc/demo"), "disabled"),
        service("log.service", command("/usr/sbin/nft", "list ruleset"), "enabled"),
    ];
    const names = ["nexus-firewall.service", "plain.service", "log.service"];
    const calls = [];
    const ctx = {
        tool: () => "nft",
        readUnit: async args => {
            calls.push(args);
            if (args[1] === "list-unit-files")
                return { ok: true, output: [...names.map(n => n + " disabled enabled"),
                    "nftables.service disabled enabled", "template@.service enabled enabled",
                    "other.service alias -"].join("\n") };
            assert.equal(args[1], "show");
            assert.deepEqual(Array.from(args.slice(args.indexOf("--") + 1)), names);
            return { ok: true, output: units.join("\n\n") };
        },
        read: async args => args[0] === "sh"
            ? { ok: true, output: "BOOT=disabled\nFLUSH=ruleset\nSAVE=pending" }
            : { ok: true, output: "table inet demo {\nchain input {\n type filter hook input priority filter; policy drop;\n}\n}" },
    };
    const read = vm.runInContext("FIREWALL_BACKENDS.nftables.read", api);
    const parsed = await read(ctx);
    const details = Object.fromEntries(parsed.details);
    assert.match(details["Standard loader"], /disabled/);
    assert.match(details["Detected alternative loaders"], /nexus-firewall.service \(enabled\) — Possible loader/);
    assert.match(details["Detected alternative loaders"], /plain.service \(disabled\) — ExecStart uses nft -f/);
    assert.doesNotMatch(details["Detected alternative loaders"], /log.service|incomplete/);
    assert.equal(details["Configured for boot"], names[0]);
    assert.equal(details["Verified after reboot"], "Not verified");
    assert.ok(parsed.readOnly);
    assert.equal(parsed.chains.length, 0);
    assert.ok(parsed.notices.some(text => text.includes("flush ruleset")));
    assert.ok(parsed.notices.every(text => !/not been verified|another service|not been saved/i.test(text)));
    await read(ctx);
    assert.equal(calls.length, 2, "the next automatic refresh reuses the service inventory");
});

test("static and runtime-only enablement never verify a boot configuration", async () => {
    const api = app();
    for (const state of ["enabled-runtime", "static", "indirect", "disabled"]) {
        const persist = api.parsePersistenceReport("BOOT=" + state);
        persist.discovery = { complete: true, units: new Map([["site.service", { evidence: "fixture", fileState: state }]]) };
        const details = Object.fromEntries(api.nftablesLoaderDetails(persist));
        assert.equal(details["Configured for boot"], "No persistently enabled loader identified");
        assert.equal(details["Verified after reboot"], "Not verified");
    }
});

test("a failed or truncated inspection remains visibly inconclusive", async () => {
    const api = app();
    for (const failure of ["list-unit-files", "show", "empty"]) {
        const discovery = await api.discoverNftablesLoaders(async args => ({
            ok: args[1] !== failure, output: args[1] === "list-unit-files" ? "x.service enabled enabled" : "",
        }));
        assert.equal(discovery.complete, false);
        const details = Object.fromEntries(api.nftablesLoaderDetails({ discovery }));
        assert.match(details["Detected alternative loaders"], /incomplete/);
        assert.match(details["Configured for boot"], /incomplete/);
    }
});

test("standard enabled service and matching saved file still require a reboot check", () => {
    const api = app();
    const persist = api.parsePersistenceReport("BOOT=enabled\nSAVE=saved");
    persist.discovery = { complete: true, units: new Map() };
    const details = Object.fromEntries(api.nftablesLoaderDetails(persist));
    assert.equal(details["Configured for boot"], "nftables.service");
    assert.equal(details["Verified after reboot"], "Not verified");
    assert.equal(api.nftablesPersistenceForDisplay(persist).state, "saved");
});
