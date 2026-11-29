// Regression tests for the actual helper in src/index.js (Node built-in test runner).
// These tests read repository code; they never execute nft, systemctl or other commands.
// SPDX-License-Identifier: LGPL-2.1-or-later
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");

const source = fs.readFileSync(path.join(__dirname, "..", "src", "index.js"), "utf8");
const start = source.indexOf("function assessNftablesInputPolicy(");
const end = source.indexOf("function parseNftablesRuleset(", start);
assert.ok(start !== -1 && end > start, "Policy helper must appear before the ruleset parser");
assert.ok(source.includes("const inputPolicy = assessNftablesInputPolicy(hookChains);"), "Parser must invoke the helper");
const context = vm.createContext({});
vm.runInContext(source.slice(start, end), context, { filename: "src/index.js (extracted helper)" });
const assess = vm.runInContext("assessNftablesInputPolicy", context);

const input = (family, policy, extra = {}) => ({ family, policy, hook: "input", kind: "filter", ...extra });
const check = (chains, ipv4, ipv6, bothDefaultDrop) => {
    const result = assess(chains);
    assert.equal(result.ipv4, ipv4);
    assert.equal(result.ipv6, ipv6);
    assert.equal(result.bothDefaultDrop, bothDefaultDrop);
};

test("Nexus inet DROP plus Fail2Ban inet ACCEPT covers both stacks, irrespective of order", () => {
    check([input("inet", "accept"), input("inet", "drop")], "drop", "drop", true);
    check([input("inet", "drop"), input("inet", "accept")], "drop", "drop", true);
});
test("An inet DROP chain covers IPv4 and IPv6", () => {
    check([input("inet", "drop")], "drop", "drop", true);
});
test("Separate ip/ip6 DROP policies cover both stacks", () => {
    check([input("ip", "drop"), input("ip6", "drop")], "drop", "drop", true);
});
test("IPv4 DROP with IPv6 ACCEPT must not report both default DROP", () => {
    check([input("ip", "drop"), input("ip6", "accept")], "drop", "accept", false);
});
test("IPv4 DROP without IPv6 chain is unknown for IPv6", () => {
    check([input("ip", "drop")], "drop", "unknown", false);
});
test("ACCEPT policies are not mislabeled as DROP", () => {
    check([input("inet", "accept")], "accept", "accept", false);
});
test("No input filter base chains gives unknown, not an all-clear", () => {
    check([], "unknown", "unknown", false);
});
test("Forward/output, nat and netdev are outside the scoped analysis", () => {
    check([
        input("inet", "drop", { hook: "forward" }),
        input("inet", "drop", { hook: "output" }),
        input("inet", "drop", { kind: "nat" }),
        input("netdev", "drop"),
        input("inet", "accept"),
    ], "accept", "accept", false);
});
test("Unrecognized policy is unknown, not implicitly ACCEPT", () => {
    check([input("inet", "not-parsed")], "unknown", "unknown", false);
});
