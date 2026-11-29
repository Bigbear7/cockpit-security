// SPDX-License-Identifier: LGPL-2.1-or-later

const { readFile, readdir } = require("node:fs/promises");
const path = require("node:path");
const gettextParser = require("gettext-parser");

const RTL_LANGUAGES = new Set(["ar", "fa", "he", "ur"]);

// Adapted from Cockpit's plural_forms_as_arrow(), LGPL-2.1-or-later:
// https://github.com/cockpit-project/cockpit/blob/main/pkg/lib/cockpit-po-plugin.js
// Validate the restricted gettext expression grammar before emitting JavaScript.
// In particular, do not evaluate PO header text with eval() or Function().
function parsePluralForms(statement) {
    const match = statement.trim().match(/^nplurals=([1-9]);\s*plural=([^;]*);?$/);
    if (!match)
        throw new Error("expected nplurals=N; plural=EXPRESSION;");

    const expression = match[2].trim();
    let index = 0;
    const consume = text => {
        if (!expression.startsWith(text, index))
            return false;
        index += text.length;
        return true;
    };

    let haveValue = false;
    const stack = [];
    while (index < expression.length) {
        if (/\s/.test(expression[index])) {
            index++;
        } else if (consume("++") || consume("--")) {
            throw new Error("increment/decrement is not permitted");
        } else if (haveValue) {
            if (["==", "!=", "<=", ">=", "&&", "||", "<<", ">>",
                "<", ">", "%", "+", "-", "&", "|", "^", "*", "/"].some(consume)) {
                haveValue = false;
            } else if (consume("?")) {
                haveValue = false;
                stack.push("?");
            } else if (consume(":")) {
                if (stack.pop() !== "?")
                    throw new Error(`unexpected ':' at position ${index - 1}`);
                haveValue = false;
            } else if (consume(")")) {
                if (stack.pop() !== "(")
                    throw new Error(`unexpected ')' at position ${index - 1}`);
            } else {
                throw new Error(`expected operator near ${JSON.stringify(expression.slice(index))}`);
            }
        } else if (["!", "~", "+", "-"].some(consume)) {
            // Unary operator; still expecting a value.
        } else if (consume("(")) {
            stack.push("(");
        } else if (consume("n")) {
            haveValue = true;
        } else if (/\d/.test(expression[index])) {
            do {
                index++;
            } while (/\d/.test(expression[index]));
            haveValue = true;
        } else {
            throw new Error(`expected value near ${JSON.stringify(expression.slice(index))}`);
        }
    }

    if (!haveValue)
        throw new Error("incomplete plural expression");
    if (stack.length)
        throw new Error(`unclosed '${stack.pop()}'`);

    return { count: Number(match[1]), expression: `n => ${expression}` };
}

function manifestStrings(value, result = new Set()) {
    if (!value || typeof value !== "object")
        return result;
    for (const [key, child] of Object.entries(value)) {
        if (key === "label" && typeof child === "string")
            result.add(child);
        if (key === "matches" && Array.isArray(child) && value.translate !== false) {
            for (const text of child) {
                if (typeof text === "string")
                    result.add(text);
            }
        }
        manifestStrings(child, result);
    }
    return result;
}

function renderCatalog(language, pluralForms, messages) {
    const direction = RTL_LANGUAGES.has(language.split(/[_@-]/)[0]) ? "rtl" : "ltr";
    const header = `"": { "language": ${JSON.stringify(language)}, ` +
        `"language-direction": ${JSON.stringify(direction)}, ` +
        `"plural-forms": ${pluralForms.expression} }`;
    const entries = messages.map(([key, values]) =>
        `${JSON.stringify(key)}: ${JSON.stringify([null, ...values])}`);
    return "// Generated from PO sources; do not edit.\n" +
        `cockpit.locale({\n${[header, ...entries].map(line => "    " + line).join(",\n")}\n});\n`;
}

// Compile first, then let build.js replace dist/. A malformed catalog must not
// remove the previously working build. The PO parser handles quoting, multiline
// strings, contexts, plural entries and obsolete entries using gettext syntax.
async function compileTranslations(poDirectory = "po", manifestFile = "src/manifest.json") {
    const manifest = JSON.parse(await readFile(manifestFile, "utf8"));
    const labels = manifestStrings(manifest);
    const files = (await readdir(poDirectory)).filter(file => file.endsWith(".po")).sort();
    const output = [];

    for (const filename of files) {
        const poPath = path.join(poDirectory, filename);
        try {
            const parsed = gettextParser.po.parse(await readFile(poPath), {
                defaultCharset: "utf-8",
                validation: true,
            });
            const headers = Object.fromEntries(Object.entries(parsed.headers)
                .map(([key, value]) => [key.toLowerCase(), value]));
            const language = (headers.language || "").trim();
            if (!/^[A-Za-z][A-Za-z0-9_@-]*$/.test(language))
                throw new Error("missing or invalid Language header");
            const normalize = text => text.toLowerCase().replace(/_/g, "-");
            const locale = path.basename(filename, ".po");
            if (normalize(language) !== normalize(locale))
                throw new Error(`Language ${JSON.stringify(language)} does not match filename ${filename}`);

            let pluralForms;
            try {
                pluralForms = parsePluralForms(headers["plural-forms"] || "");
            } catch (error) {
                throw new Error(`invalid Plural-Forms: ${error.message}`);
            }

            const messages = [];
            const menuMessages = [];
            for (const [context, translations] of Object.entries(parsed.translations)) {
                for (const [msgid, translation] of Object.entries(translations)) {
                    if (!msgid || /\bfuzzy\b/.test(translation.comments?.flag || ""))
                        continue;
                    if (!translation.msgstr.some(text => text.length))
                        continue;

                    const count = translation.msgid_plural ? pluralForms.count : 1;
                    if (translation.msgstr.length > count)
                        throw new Error(`too many translation forms for ${JSON.stringify(msgid)}`);
                    const values = Array.from({ length: count }, (_, index) => translation.msgstr[index] || "");
                    const key = context ? `${context}\u0004${msgid}` : msgid;
                    const entry = [key, values];
                    messages.push(entry);

                    const references = (translation.comments?.reference || "").split(/\s+/);
                    if ((!context && labels.has(msgid)) ||
                        references.some(ref => /(?:^|\/)manifest\.json(?::\d+)?$/.test(ref)))
                        menuMessages.push(entry);
                }
            }
            output.push({ filename: `po.${locale}.js`, contents: renderCatalog(language, pluralForms, messages) });
            output.push({ filename: `po.manifest.${locale}.js`, contents: renderCatalog(language, pluralForms, menuMessages) });
        } catch (error) {
            throw new Error(`${poPath}: ${error.message}`);
        }
    }

    return output;
}

module.exports = { compileTranslations };
