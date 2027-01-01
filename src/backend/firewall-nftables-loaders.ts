/* SPDX-License-Identifier: LGPL-2.1-or-later */

import cockpit from "cockpit";

import type { FirewallContext, FirewallPersistInfo } from "./firewall-types";
import { parseSystemdShow } from "./system";

const _ = cockpit.gettext;
type ReadUnit = FirewallContext["readUnit"];

interface Loader {
    name: string;
    state: string;
    evidence: string;
}

export interface LoaderDiscovery {
    loaders: Loader[];
    complete: boolean;
}

// Treat ExecStart as data. A wrapper name is only a hint, never proof of a load.
function loaderEvidence(execStart: string): string {
    let candidate = false;
    for (const match of execStart.matchAll(/\{ path=([^;]+?) ; argv\[\]=(.+?) ; ignore_errors=/g)) {
        const executable = match[1].split("/").pop() || "";
        if (executable === "nft" && /^\S+\s+(?:-f\s+|--file(?:=|\s+))\S+$/.test(match[2]))
            return _("Direct nft file load");
        const parts = executable.toLowerCase().replace(/\.sh$/, "").split(/[-_.]/);
        if (parts.some(word => ["nft", "nftables", "firewall"].includes(word)) &&
            parts.some(word => ["load", "loader", "restore", "apply"].includes(word)))
            candidate = true;
    }
    return candidate ? _("Possible wrapper") : "";
}

// Filter on the host first. Only request ExecStart for likely firewall units,
// including inactive oneshots. Do not retain or display raw command lines.
async function discoverLoaders(readUnit: ReadUnit): Promise<LoaderDiscovery> {
    const list = await readUnit(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager", "--full",
        "--", "*nft*.service", "*firewall*.service", "*netfilter*.service"]);
    const loaders: Loader[] = [];
    if (!list.ok || !list.output.trim())
        return { loaders, complete: list.ok };

    const names: string[] = [];
    let complete = true;
    for (const line of list.output.trim().split(/\r?\n/)) {
        const [name, state] = line.trim().split(/\s+/);
        if (!/^[\w:@.\\-]+\.service$/.test(name) || !state) {
            complete = false;
        } else if (/(?:nft|firewall|netfilter)/.test(name) && name !== "nftables.service" &&
                   !name.endsWith("@.service") && state !== "alias" && !state.startsWith("masked")) {
            names.push(name);
        }
    }

    for (let i = 0; i < names.length; i += 64) {
        const batch = names.slice(i, i + 64);
        const result = await readUnit(["systemctl", "show", "--no-pager", "--all",
            "--property=Id,LoadState,ExecStart,UnitFileState", "--", ...batch]);
        if (!result.ok) {
            complete = false;
            continue;
        }
        const missing = new Set(batch);
        for (const block of result.output.split(/\n\s*\n/)) {
            // Oneshot units may have repeated ExecStart properties.
            const { Id, LoadState, UnitFileState } = parseSystemdShow(block);
            const starts = [...block.matchAll(/^ExecStart=(.*)$/gm)].map(match => match[1]);
            if (!missing.delete(Id) || LoadState !== "loaded" || !UnitFileState || !starts.length) {
                complete = false;
                continue;
            }
            const evidence = loaderEvidence(starts.join("\n"));
            if (evidence)
                loaders.push({ name: Id, state: UnitFileState, evidence });
        }
        if (missing.size)
            complete = false;
    }
    return { loaders, complete };
}

// Share in-flight reads between refreshes. Never cache the standard service's
// state here: it participates in the existing edit guard.
const cache = new WeakMap<ReadUnit, { expires: number; result: Promise<LoaderDiscovery> }>();

export function readAlternativeLoaders(readUnit: ReadUnit): Promise<LoaderDiscovery> {
    const entry = cache.get(readUnit);
    if (entry && Date.now() < entry.expires)
        return entry.result;
    const result = discoverLoaders(readUnit);
    cache.set(readUnit, { expires: Date.now() + 60000, result });
    return result;
}

export function loaderDetails(persist: FirewallPersistInfo, discovery?: LoaderDiscovery): [string, string][] {
    const detected: string[] = [];
    const enabled: string[] = [];
    if (persist.loadedAtBoot)
        enabled.push("nftables.service");
    for (const { name, state, evidence } of discovery?.loaders || []) {
        detected.push(cockpit.format(_("$0 ($1) — $2"), name, state, evidence));
        if (state === "enabled")
            enabled.push(name);
    }
    if (persist.loadedAtBoot && !discovery) {
        detected.push(_("Not checked"));
    } else if (!discovery?.complete) {
        detected.push(_("Service inspection incomplete"));
        enabled.push(_("Service inspection incomplete"));
    }
    if (!persist.boot)
        enabled.push(_("Standard service state unknown"));
    return [
        [_("Standard loader"), cockpit.format(_("nftables.service ($0)"), persist.boot || _("Unknown"))],
        [_("Possible alternative loaders"), detected.join(", ") || _("No match among nft, firewall or netfilter service names")],
        [_("Enabled loader candidates"), enabled.join(", ") || _("No persistently enabled loader identified")],
        [_("Verified after reboot"), _("Not verified")],
    ];
}
