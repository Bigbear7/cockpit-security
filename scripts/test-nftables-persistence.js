"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { test } = require("node:test");

const source = fs.readFileSync("src/index.js", "utf8");
const match = source.match(/function nftablesPersistenceForDisplay\(persist\) \{[\s\S]*?\n\}/);
assert.ok(match, "Persistence display helper is present");
const fn = vm.runInNewContext(`(${match[0]})`);

function base(extra = {}) {
    return { mechanism: "nftables.service", file: "/etc/nftables.conf",
             state: "pending", loadedAtBoot: false,
             flushesEverything: true, declaredTables: ["inet demo"], ...extra };
}

test("disabled standard loader does not imply runtime rules are nonpersistent", () => {
    const output = fn(base());
    assert.equal(output.state, "unknown");
    assert.equal(output.file, "");
});
test("disabled loader remains disabled for conservative read-only guards", () => {
    const output = fn(base());
    assert.equal(output.loadedAtBoot, false);
});
test("flush-risk flag survives the display normalization", () => {
    assert.equal(fn(base()).flushesEverything, true);
});
test("the original persistence result is not mutated", () => {
    const original = base();
    fn(original);
    assert.equal(original.state, "pending");
    assert.equal(original.file, "/etc/nftables.conf");
});
test("an enabled standard loader retains its verified state and file", () => {
    const original = base({ loadedAtBoot: true, state: "saved" });
    assert.equal(fn(original), original);
});
test("an unresolved loader does not become an affirmative persistence claim", () => {
    const original = base({ loadedAtBoot: undefined, state: "unknown" });
    assert.equal(fn(original), original);
});
test("no available data remains unknown", () => {
    assert.equal(fn(null), null);
});
test("read-only nftables gate stays tied to the standard service", () => {
    const nftParser = source.split("function parseNftablesRuleset(output, persist) {")[1]
        ?.split("function describeNftablesPolicy(policy) {")[0];
    assert.ok(nftParser, "nftables parser exists");
    assert.match(nftParser, /const serviceManaged = persist\?\.loadedAtBoot === true/);
    assert.match(nftParser, /const editableChains = serviceManaged/);
    assert.match(nftParser, /const persistenceView = nftablesPersistenceForDisplay\(persist\)/);
    assert.match(nftParser, /persistDetail\(persistenceView\)/);
    assert.match(nftParser, /: persistenceView,/);
});
test("unsafe instruction to enable nftables.service is removed from warnings", () => {
    const nftParser = source.split("function parseNftablesRuleset(output, persist) {")[1]
        ?.split("function describeNftablesPolicy(policy) {")[0];
    assert.ok(nftParser);
    assert.doesNotMatch(nftParser, /Use the iptables backend to change rules, or enable nftables\.service first/);
    assert.match(nftParser, /restart persistence has not been verified/);
});
test("new strings are present in simplified Chinese catalog", () => {
    const po = fs.readFileSync("po/zh_CN.po", "utf8");
    for (const msg of [
        'Rules found: $0. This view is read-only$1.',
        'nftables.service is disabled; another service may restore these rules at boot. Persistence is not verified here.',
        'Some rules are managed by another tool; do not save or overwrite its rules through nftables.'
    ]) assert.ok(po.includes(`msgid "${msg}"`), msg);
});
