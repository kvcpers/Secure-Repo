// Pattern-scan engine. Pure functions over file contents: no network, no
// chrome.* APIs, so it runs unchanged in the service worker and in Node tests.
//
// A hit is evidence, not proof. The engine inventories every external server
// a repository refers to and flags code shapes common in trojanised repos.

import { DATA } from "./rules-data.js";

export const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const RANK_TO_SEVERITY = ["info", "low", "medium", "high", "critical"];
const SCORE = { critical: 40, high: 20, medium: 8, low: 3, info: 1 };
const RISK_RANK = { high: 3, medium: 2, low: 1, info: 0 };
const MAX_HITS_PER_RULE = 6;
const MAX_URLS_PER_FILE = 400;

const re = (spec, extra = "") => new RegExp(spec.source, [...new Set(spec.flags + extra)].join(""));

const RULES = DATA.RULES.map((r) => ({
  ...r,
  kinds: r.kinds ? new Set(r.kinds) : null,
  pattern: new RegExp(r.source, r.flags),
  needles: DATA.PREFILTER[r.id] || null,
}));
const R = Object.fromEntries(Object.entries(DATA.RE).map(([k, v]) => [k, re(v)]));
const AUTORUN = DATA.AUTORUN.map((a) => ({
  ...a,
  pathRe: new RegExp(a.path),
  bodyRe: new RegExp(a.body, a.bodyFlags),
}));
const CI_RE = new RegExp(DATA.CI_RE.source, "i");
const SETS = Object.fromEntries(
  ["MANIFEST_NAMES", "LOCKFILE_NAMES", "CONFIG_EXTS", "DOC_EXTS", "DATA_EXTS", "VENDORED_PARTS", "EXEC_EXTS", "ZIP_CONTAINER_EXTS"].map(
    (k) => [k, new Set(DATA[k])],
  ),
);

const FLAG_RISK = {};
export const FLAG_DESCRIPTIONS = {};
for (const [flag, v] of Object.entries(DATA.HOST_FLAGS)) {
  FLAG_RISK[flag] = v.risk;
  FLAG_DESCRIPTIONS[flag] = v.why;
}
for (const [flag, v] of Object.entries(DATA.EXTRA_FLAGS)) {
  FLAG_RISK[flag] = v.risk;
  FLAG_DESCRIPTIONS[flag] = v.why;
}

// ---------------------------------------------------------------------------
// File classification
// ---------------------------------------------------------------------------

function extOf(name) {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(dot).toLowerCase() : "";
}

export function classify(path, content) {
  const lower = path.toLowerCase();
  const parts = lower.split("/");
  const name = parts[parts.length - 1];
  const ext = extOf(name);
  const vendored = parts.slice(0, -1).some((p) => SETS.VENDORED_PARTS.has(p));

  let minified = false;
  if (content) {
    const sample = content.slice(0, 20000);
    let newlines = 1;
    for (let i = sample.indexOf("\n"); i !== -1; i = sample.indexOf("\n", i + 1)) newlines++;
    minified =
      name.endsWith(".min.js") || name.endsWith(".bundle.js") || name.endsWith(".min.css") ||
      (sample.length > 3000 && sample.length / newlines > 400);
  }
  const kind = (k, language, min = minified) => ({ kind: k, language, vendored, minified: min });

  if (SETS.LOCKFILE_NAMES.has(name)) return kind("data", "Lockfile", false);
  if (CI_RE.test(lower)) return kind("ci", DATA.SCRIPT_EXTS[ext] || DATA.CODE_EXTS[ext] || "CI / tooling config");
  if (
    SETS.MANIFEST_NAMES.has(name) || name.startsWith("dockerfile") || name.startsWith("requirements") ||
    name.endsWith(".dockerfile") || name.endsWith(".gemspec")
  ) {
    return kind("manifest", DATA.CODE_EXTS[ext] || "Build / install manifest");
  }
  if (DATA.SCRIPT_EXTS[ext]) return kind("script", DATA.SCRIPT_EXTS[ext]);
  if (DATA.CODE_EXTS[ext]) return kind("code", DATA.CODE_EXTS[ext]);
  if (content && content.startsWith("#!")) return kind("script", "Script");
  if (SETS.DOC_EXTS.has(ext) || ["readme", "license", "licence", "notice", "authors", "changelog"].includes(name)) {
    return kind("doc", "Documentation", false);
  }
  if (SETS.CONFIG_EXTS.has(ext)) return kind("config", "Config");
  if (SETS.DATA_EXTS.has(ext)) return kind("data", "Data", false);
  return kind("other", "Text");
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

class Lines {
  constructor(content) {
    const starts = [0];
    for (let i = content.indexOf("\n"); i !== -1; i = content.indexOf("\n", i + 1)) starts.push(i + 1);
    this.starts = starts;
  }
  at(offset) {
    let lo = 0;
    let hi = this.starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (this.starts[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return [lo + 1, offset - this.starts[lo]];
  }
}

function lineOf(content, offset) {
  let n = 1;
  for (let i = content.indexOf("\n"); i !== -1 && i < offset; i = content.indexOf("\n", i + 1)) n++;
  return n;
}

function snippet(content, start, end) {
  const lineStart = content.lastIndexOf("\n", start - 1) + 1;
  let lineEnd = content.indexOf("\n", end);
  if (lineEnd === -1) lineEnd = content.length;
  const lo = Math.max(lineStart, start - 90);
  const hi = Math.min(lineEnd, Math.max(end, start + 60) + 110);
  let text = content
    .slice(lo, hi)
    .replace(/[ \t]{12,}/g, (m) => ` ⟪${m.length} spaces⟫ `)
    .trim();
  if (text.length > 300) text = text.slice(0, 300) + "…";
  return (lo > lineStart ? "…" : "") + text + (hi < lineEnd ? "…" : "");
}

const suffixMatch = (host, suffixes) => suffixes.some((s) => host === s || host.endsWith("." + s));

function parseIPv4(text) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.every((n) => n <= 255) ? o : null;
}

function isNonPublicIPv4(o) {
  const [a, b] = o;
  return (
    a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0) ||
    (a === 198 && (b === 18 || b === 19)) ||
    // Ranges reserved for documentation and examples.
    (a === 198 && b === 51 && o[2] === 100) ||
    (a === 203 && b === 0 && o[2] === 113)
  );
}

function maxRisk(flags) {
  return flags.reduce((best, f) => (RISK_RANK[FLAG_RISK[f]] > RISK_RANK[best] ? FLAG_RISK[f] : best), "info");
}

function classifyHost(host, url) {
  const flags = [];
  const ip = parseIPv4(host);
  if (ip) {
    flags.push(isNonPublicIPv4(ip) ? "local" : "raw-ip");
  } else {
    if (host.endsWith(".onion") || host.includes(".onion.")) flags.push("onion");
    for (const [flag, v] of Object.entries(DATA.HOST_FLAGS)) {
      if (suffixMatch(host, v.suffixes)) flags.push(flag);
    }
    if (url.includes("/api/webhooks/") && suffixMatch(host, ["discord.com", "discordapp.com"])) flags.push("discord-webhook");
    if (DATA.ABUSED_TLDS.some((t) => host.endsWith(t))) flags.push("abused-tld");
    if (!flags.length) {
      const internal = [".local", ".internal", ".test", ".invalid", ".localhost"].some((t) => host.endsWith(t));
      flags.push(suffixMatch(host, DATA.COMMON_SUFFIXES) || internal ? "common" : "unrecognized");
    }
  }
  return { flags, risk: maxRisk(flags) };
}

function cleanHost(raw) {
  const host = raw.trim().replace(/^\.+|\.+$/g, "").toLowerCase();
  if (!host || host.length > 120 || /[$%{}<>*@ _]/.test(host)) return null;
  if (host === "localhost") return host;
  if (!host.includes(".")) return null;
  if (parseIPv4(host)) return host;
  const labels = host.split(".");
  if (!labels.every((l) => /^[a-z0-9-]{1,63}$/.test(l))) return null;
  if (!/^(?:[a-z]{2,24}|xn--[a-z0-9-]+)$/.test(labels[labels.length - 1])) return null;
  return host;
}

function plausiblePublicIp(text) {
  const o = parseIPv4(text);
  if (!o || isNonPublicIPv4(o)) return false;
  return o[0] >= 1 && Math.max(...o) >= 20 && !["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"].includes(text);
}

function urlHost(url) {
  const m = /^[a-z]+:\/\/(?:[^/?#@]*@)?(\[[^\]]+\]|[^/?#:]+)/i.exec(url);
  return m ? cleanHost(m[1]) : null;
}

const fresh = (regex) => {
  regex.lastIndex = 0;
  return regex;
};

function b64decode(token) {
  try {
    const padded = token + "=".repeat((4 - (token.length % 4)) % 4);
    return new TextDecoder().decode(Uint8Array.from(atob(padded), (c) => c.charCodeAt(0)));
  } catch {
    // The run of base64 characters can spill past the encoded URL; trim and retry.
    try {
      const cut = token.slice(0, token.length - (token.length % 4));
      return new TextDecoder().decode(Uint8Array.from(atob(cut), (c) => c.charCodeAt(0)));
    } catch {
      return null;
    }
  }
}

function hexDecode(hex) {
  let out = "";
  for (let i = 0; i + 1 < hex.length; i += 2) out += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16));
  return out;
}

// ---------------------------------------------------------------------------
// External endpoints
// ---------------------------------------------------------------------------

function extractEndpoints(content, lines, kind, lockfile) {
  const hits = [];
  const seen = new Set();

  const add = (host, url, offset, extra = []) => {
    if (!host || hits.length >= MAX_URLS_PER_FILE) return;
    if (lockfile) {
      // Only package sources matter here; lockfiles also quote funding and
      // advisory links, which are not where code comes from.
      if (suffixMatch(host, DATA.REGISTRY_SUFFIXES) || !fresh(R.PACKAGE_URL_RE).test(url)) return;
      extra = [...extra, "non-registry-package"];
    }
    const [line, col] = lines.at(offset);
    const key = host + "\n" + line;
    if (seen.has(key)) return;
    seen.add(key);
    let { flags, risk } = classifyHost(host, url);
    if (extra.length) {
      flags = [...flags.filter((f) => f !== "common" && f !== "unrecognized"), ...extra];
      risk = maxRisk(flags);
    }
    hits.push({ host, url: url.slice(0, 200), line, col, flags, risk });
  };

  let count = 0;
  for (const m of content.matchAll(R.URL_RE)) {
    if (++count > MAX_URLS_PER_FILE * 5) break;
    const url = m[0].replace(/[.,:;'"!?)]+$/, "");
    add(urlHost(url), url, m.index);
  }

  if (kind.kind !== "doc" && kind.kind !== "data") {
    for (const m of content.matchAll(R.HOST_PORT_RE)) {
      const host = m[1] || m[3] || m[5] || m[7];
      const port = m[2] || m[4] || m[6] || m[8];
      if (m[5] && !plausiblePublicIp(host)) continue;
      const cleaned = cleanHost(host);
      if (cleaned) add(cleaned, port ? `${cleaned}:${port}` : cleaned, m.index);
    }
  }

  // Disguised URLs: decode them so the real destination shows up in the inventory.
  const urlAtStart = (text) => {
    const m = fresh(R.URL_RE).exec(text);
    return m && m.index === 0 ? m[0] : null;
  };
  if (content.includes(DATA.HIDDEN_URL_NEEDLES.base64)) {
    for (const m of content.matchAll(R.B64_URL_RE)) {
      const decoded = b64decode(m[0].replace(/=+$/, ""));
      const url = decoded && urlAtStart(decoded);
      if (url) add(urlHost(url), url, m.index, ["hidden-url"]);
    }
  }
  if (content.includes(DATA.HIDDEN_URL_NEEDLES.hex)) {
    for (const m of content.matchAll(R.HEX_URL_RE)) {
      const url = urlAtStart(hexDecode(m[0]));
      if (url) add(urlHost(url), url, m.index, ["hidden-url"]);
    }
  }
  if (DATA.HIDDEN_URL_NEEDLES.reversed.some((n) => content.includes(n))) {
    for (const m of content.matchAll(R.REV_URL_RE)) {
      const url = urlAtStart([...m[0]].reverse().join(""));
      if (url) add(urlHost(url), url, m.index, ["hidden-url"]);
    }
  }
  return hits;
}

// ---------------------------------------------------------------------------
// File-aware checks
// ---------------------------------------------------------------------------

const indicator = (o) => ({ count: 1, col: 0, lines: [], positions: [], ...o });

function firstLineOf(content, needle) {
  const pos = content.indexOf(needle);
  return pos >= 0 ? lineOf(content, pos) : 1;
}

function checkPackageJson(content, scan, referenced) {
  let data;
  try {
    data = JSON.parse(content);
  } catch {
    return;
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) return;
  const base = scan.path.includes("/") ? scan.path.slice(0, scan.path.lastIndexOf("/") + 1) : "";
  const scripts = data.scripts;
  if (scripts && typeof scripts === "object") {
    for (const name of DATA.NPM_AUTO_SCRIPTS) {
      const cmd = scripts[name];
      if (typeof cmd !== "string" || !cmd.trim()) continue;
      let severity = "medium";
      let extra = " Check what the script it calls actually does.";
      if (fresh(R.NPM_DANGER_RE).test(cmd)) {
        severity = "high";
        extra = " It downloads, decodes or evaluates something inline.";
      } else if (fresh(R.NPM_BENIGN_RE).test(cmd)) {
        severity = "low";
        extra = " It calls a well-known build tool.";
      }
      scan.indicators.push(
        indicator({
          ruleId: `npm-${name}`, category: "install_hook", severity,
          title: `npm '${name}' script runs automatically`,
          why: `npm executes this on your machine during \`npm install\`, before you have run anything yourself.${extra}`,
          line: firstLineOf(content, `"${name}"`),
          snippet: `"${name}": "${cmd.slice(0, 240)}"`,
        }),
      );
      for (const m of cmd.matchAll(R.SCRIPT_PATH_RE)) {
        const target = (base + m[1].replace(/^\.\//, "")).replace(/^\/+/, "");
        referenced.set(target, `Executed automatically by the npm '${name}' script in ${scan.path}.`);
      }
    }
  }
  for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
    const deps = data[section];
    if (!deps || typeof deps !== "object") continue;
    for (const [dep, spec] of Object.entries(deps)) {
      if (typeof spec !== "string") continue;
      if (/^(?:workspace:|file:|link:|npm:)/.test(spec)) continue;
      if (!/^(?:https?:\/\/|git\+|git:\/\/|github:|[\w-]+\/[\w.-]+(?:#|$))/.test(spec)) continue;
      scan.indicators.push(
        indicator({
          ruleId: "npm-url-dependency", category: "install_hook",
          severity: spec.startsWith("http") ? "medium" : "low",
          title: "Dependency installed from a URL instead of the npm registry",
          why: "The package comes from a location its owner can change at will, with no registry review or version pinning.",
          line: firstLineOf(content, `"${dep}"`),
          snippet: `"${dep}": "${spec.slice(0, 200)}"`,
        }),
      );
    }
  }
}

function checkSetupPy(content, scan) {
  const hook = fresh(R.SETUP_HOOK_RE).exec(content);
  const action = fresh(R.SETUP_ACTION_RE).exec(content);
  if (!hook && !action) return;
  let severity = "medium";
  let title = "setup.py makes network or process calls";
  if (hook && action) {
    severity = "high";
    title = "setup.py overrides an install command and makes network / process calls";
  } else if (hook) {
    title = "setup.py overrides an install command";
  }
  const m = action || hook;
  scan.indicators.push(
    indicator({
      ruleId: "setup-py-hook", category: "install_hook", severity, title,
      why: "setup.py runs on your machine during `pip install`. Anything beyond describing the package deserves a close look.",
      line: lineOf(content, m.index),
      snippet: snippet(content, m.index, m.index + m[0].length),
    }),
  );
}

function fileAwareChecks(scan, content, referenced) {
  const lower = scan.path.toLowerCase();
  const name = lower.slice(lower.lastIndexOf("/") + 1);
  if (name === "package.json") checkPackageJson(content, scan, referenced);
  else if (name === "setup.py") checkSetupPy(content, scan);
  for (const check of AUTORUN) {
    if (!check.pathRe.test(lower)) continue;
    const m = check.bodyRe.exec(content);
    if (!m) continue;
    scan.indicators.push(
      indicator({
        ruleId: "autorun-" + check.title.toLowerCase().replace(/\W+/g, "-").slice(0, 40),
        category: "install_hook", severity: check.severity, title: check.title, why: check.why,
        line: lineOf(content, m.index),
        snippet: snippet(content, m.index, m.index + m[0].length),
      }),
    );
  }
}

// ---------------------------------------------------------------------------
// Binary files
// ---------------------------------------------------------------------------

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const OLE_DOC_EXTS = new Set([".doc", ".xls", ".ppt", ".msg", ".db"]);

function scanBinary(file, scan) {
  const headHex = toHex(file.head || new Uint8Array());
  const name = file.path.slice(file.path.lastIndexOf("/") + 1).toLowerCase();
  const ext = extOf(name);
  const add = (ruleId, severity, title, why) =>
    scan.indicators.push(
      indicator({
        ruleId, category: "suspicious_binary", severity, title, why, line: 0,
        snippet: `${file.path} (${file.size.toLocaleString("en-US")} bytes)`,
      }),
    );

  const execType = (DATA.EXEC_MAGIC.find(([magic]) => headHex.startsWith(magic)) || [])[1];
  const archiveType = (DATA.ARCHIVE_MAGIC.find(([magic]) => headHex.startsWith(magic)) || [])[1];
  const risky = DATA.RISKY_BINARY_EXTS[ext];

  if (execType) {
    const isOle = headHex.startsWith("d0cf11e0");
    if (ext && !SETS.EXEC_EXTS.has(ext) && !risky && !OLE_DOC_EXTS.has(ext)) {
      add(
        "binary-disguised", "high", `${execType} disguised with a '${ext}' extension`,
        "The file's contents are an executable but its name claims otherwise. That mismatch is deliberate concealment.",
      );
    } else if (!(isOle && OLE_DOC_EXTS.has(ext))) {
      add(
        "binary-executable", "medium", `Prebuilt ${execType} committed to the repo`,
        "Compiled binaries cannot be reviewed as source. You are trusting that this was built from the code shown, and nothing verifies that.",
      );
    }
    return;
  }
  if ((ext === ".pyc" || ext === ".pyo") && file.path.includes("__pycache__/")) {
    add(
      "binary-pycache", "low", "Python bytecode cache committed to the repo",
      "Bytecode is what Python actually loads when it is newer than the source, and it cannot be read as source.",
    );
    return;
  }
  if (archiveType) {
    const head = file.head || [];
    const encrypted = headHex.startsWith("504b0304") && head.length >= 8 && (head[6] & 0x01) === 1;
    if (encrypted) {
      add(
        "archive-encrypted", "high", "Password-protected ZIP archive",
        "Encryption stops GitHub and antivirus from inspecting the contents. This is the standard packaging for malware distributed through repos.",
      );
    } else if (risky) {
      add("binary-package", "medium", `${risky} committed to the repo`, "Packaged executables cannot be reviewed as source.");
    } else if (!SETS.ZIP_CONTAINER_EXTS.has(ext)) {
      add("archive-opaque", "low", `${archiveType} committed to the repo`, "The contents of this archive were not unpacked or scanned.");
    }
    return;
  }
  if (risky) {
    add("binary-package", "medium", `${risky} committed to the repo`, "This file type can execute code and cannot be reviewed as source.");
  } else if (SETS.EXEC_EXTS.has(ext)) {
    add("binary-executable", "medium", `Binary '${ext}' file committed to the repo`, "Compiled binaries cannot be reviewed as source.");
  }
}

// ---------------------------------------------------------------------------
// Scanning one file
// ---------------------------------------------------------------------------

const ENDPOINT_FLAG_CATEGORY = {
  "request-catcher": "data_exfiltration",
  "discord-webhook": "data_exfiltration",
  "chat-webhook": "data_exfiltration",
};

// A match sitting inside regular-expression syntax is a pattern that
// describes an attack, not the attack. One such line proves little, but a
// file where many different rules match this way is a signature list: an
// antivirus ruleset, a YARA-style rule file, or this extension's own tables.
const REGEX_SYNTAX_RE = /\(\?[:=!<]|\[\^|\\+[bsdwSDW][^a-z]|\{\d+,\d*\}/;
/** The rest of the line around a match, capped so minified files stay cheap. */
function nearbyText(content, start, end) {
  const lineStart = content.lastIndexOf("\n", start - 1) + 1;
  let lineEnd = content.indexOf("\n", end);
  if (lineEnd === -1) lineEnd = content.length;
  return content.slice(Math.max(lineStart, start - 240), Math.min(lineEnd, end + 240));
}

const SIGNATURE_MIN_RULES = 8;
const SIGNATURE_MIN_REGEX_RULES = 5;

const lowerSeverity = (s) => RANK_TO_SEVERITY[Math.max(SEVERITY_RANK[s] - 1, 1)];

/**
 * @param file {path, size, content: string|null, head: Uint8Array, isBinary}
 * @param referenced Map of paths that a manifest runs automatically
 */
export function scanFile(file, referenced) {
  const kind = classify(file.path, file.content);
  const scan = { path: file.path, size: file.size, kind, indicators: [], endpoints: [], score: 0, context: [] };

  if (file.content == null) {
    if (file.isBinary) {
      scan.kind = { kind: "other", language: "Binary", vendored: kind.vendored, minified: false };
      scanBinary(file, scan);
    }
    finalise(scan);
    return scan;
  }

  const content = file.content;
  const lines = new Lines(content);
  scan.endpoints = extractEndpoints(content, lines, kind, kind.language === "Lockfile");

  if (kind.kind !== "data") {
    const lowered = content.toLowerCase();
    for (const rule of RULES) {
      if (rule.kinds && !rule.kinds.has(kind.kind)) continue;
      if (rule.needles && !rule.needles.some((n) => lowered.includes(n))) continue;
      let ind = null;
      let regexLike = false;
      for (const m of content.matchAll(rule.pattern)) {
        if (!regexLike) regexLike = REGEX_SYNTAX_RE.test(nearbyText(content, m.index, m.index + m[0].length));
        const [line, col] = lines.at(m.index);
        if (!ind) {
          let severity = rule.severity;
          if (kind.kind === "doc" && !rule.docFull && severity !== "info") severity = lowerSeverity(severity);
          ind = indicator({
            ruleId: rule.id, category: rule.category, severity, title: rule.title, why: rule.why,
            line, col, snippet: snippet(content, m.index, m.index + m[0].length), count: 0,
          });
        }
        ind.count++;
        if (ind.positions.length < MAX_HITS_PER_RULE) {
          ind.positions.push([line, col]);
          ind.lines.push(line);
        } else if (ind.count >= 50 || rule.severity === "info") {
          break;
        }
      }
      if (ind) {
        ind.inPattern = regexLike; // a match sits inside regex source
        scan.indicators.push(ind);
      }
    }

    const obf = content.slice(0, 400000).match(R.OBFUSCATOR_IDENT_RE);
    if (obf && obf.length >= 8) {
      const at = content.indexOf(obf[0]);
      const [line, col] = lines.at(at);
      scan.indicators.push(
        indicator({
          ruleId: "js-obfuscator", category: "obfuscation", severity: "high",
          title: "Machine-obfuscated JavaScript",
          why: "Identifiers like _0x3fa2 are the output of javascript-obfuscator. Source repos have no reason to ship unreadable code.",
          line, col, snippet: snippet(content, at, at + obf[0].length), lines: [line], positions: [[line, col]],
        }),
      );
    }

    fileAwareChecks(scan, content, referenced);
  }

  // Flagged endpoints become findings of their own.
  const seenHosts = new Set();
  for (const ep of scan.endpoints) {
    if (ep.risk === "info" || ep.risk === "low" || seenHosts.has(ep.host)) continue;
    if (kind.kind === "doc" && ep.risk !== "high") continue;
    seenHosts.add(ep.host);
    const flag = ep.flags.reduce((best, f) => (RISK_RANK[FLAG_RISK[f] || "info"] > RISK_RANK[FLAG_RISK[best] || "info"] ? f : best));
    scan.indicators.push(
      indicator({
        ruleId: `endpoint-${flag}`,
        category: ENDPOINT_FLAG_CATEGORY[flag] || "suspicious_endpoint",
        severity: ep.risk,
        title: `Contacts ${ep.host}`,
        why: (FLAG_DESCRIPTIONS[flag] || "") + ".",
        line: ep.line, col: ep.col, snippet: ep.url, lines: [ep.line], positions: [[ep.line, ep.col]],
        destination: ep.url,
      }),
    );
  }

  if (!markSignatureFile(scan)) combinationChecks(scan);
  finalise(scan);
  return scan;
}

/**
 * If the file is a list of detection signatures, report that once and drop
 * everything matched inside it to low. The matches stay visible, so padding a
 * malicious file with regex-looking lines buys a lower rating, not silence.
 */
function markSignatureFile(scan) {
  const hits = reportable(scan.indicators);
  if (hits.length < SIGNATURE_MIN_RULES) return false;
  if (hits.filter((i) => i.inPattern).length < SIGNATURE_MIN_REGEX_RULES) return false;
  for (const ind of hits) {
    ind.severity = "low";
    ind.inSignatures = true;
  }
  scan.indicators.push(
    indicator({
      ruleId: "signature-file", category: "obfuscation", severity: "medium",
      title: "File is a list of detection signatures",
      why: `${hits.length} different attack patterns matched here, most of them inside regular expressions. That is what a security tool's rule file looks like. The individual matches are listed at low severity; skim the file to confirm it only describes these patterns and does not perform them.`,
      line: 0, snippet: "",
    }),
  );
  return true;
}

function combinationChecks(scan) {
  const ids = new Set(scan.indicators.map((i) => i.ruleId));
  const cats = new Set(scan.indicators.filter((i) => SEVERITY_RANK[i.severity] >= 2).map((i) => i.category));
  const hasNet = ids.has("cap-network") || scan.indicators.some((i) => i.ruleId.startsWith("endpoint-"));
  const anchor = (key) => scan.indicators.find((i) => i.ruleId === key || i.category === key);
  const derived = (a, o) =>
    scan.indicators.push(indicator({ line: a.line, col: a.col, snippet: a.snippet, lines: [...a.lines], positions: [...a.positions], ...o }));

  if (cats.has("credential_theft") && hasNet) {
    derived(anchor("credential_theft"), {
      ruleId: "combo-credentials-network", category: "data_exfiltration", severity: "high",
      title: "Reads credential stores and talks to the network in the same file",
      why: "Collecting secrets and having a way to send them out is the whole recipe for a stealer.",
    });
  }
  if (ids.has("cap-decode") && ids.has("cap-eval") && ids.has("cap-network") && scan.kind.kind !== "doc") {
    derived(anchor("cap-eval"), {
      ruleId: "combo-decode-eval-network", category: "remote_code_execution", severity: "medium",
      title: "Decodes data, evaluates code and uses the network in the same file",
      why: "Together these are the building blocks of a loader that fetches and runs a hidden payload.",
    });
  }
  if (ids.has("clipboard-access") && ids.has("crypto-address-pattern")) {
    derived(anchor("clipboard-access"), {
      ruleId: "combo-clipper", category: "credential_theft", severity: "high",
      title: "Watches the clipboard for cryptocurrency addresses",
      why: "This is how clipper malware replaces a copied wallet address with the attacker's.",
    });
  }
}

function finalise(scan) {
  let info = 0;
  let score = 0;
  for (const ind of scan.indicators) {
    if (!ind.lines.length && ind.line) {
      ind.lines = [ind.line];
      ind.positions = [[ind.line, ind.col]];
    }
    if (ind.severity === "info") info++;
    else score += SCORE[ind.severity];
  }
  scan.score = score + Math.min(info, 5);
  scan.indicators.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.line - b.line);
}

export const reportable = (indicators, minimum = "low") =>
  indicators.filter((i) => i.category !== "capability" && SEVERITY_RANK[i.severity] >= SEVERITY_RANK[minimum]);

// ---------------------------------------------------------------------------
// Report assembly
// ---------------------------------------------------------------------------

// Test suites and fixtures are full of strings that look hostile on purpose
// (wipe commands, made-up IPs). With no reviewer to tell the difference, hits there
// are reported one level lower. Concealment is never softened: a disguised
// binary or off-screen code is just as wrong inside a tests folder.
const TEST_PATH_RE = /(^|\/)(tests?|__tests__|specs?|fixtures?|testdata|test[-_]data|e2e|mocks?|__mocks__|examples?|samples?|benchmarks?)\/|[._-](test|spec)\.[a-z]+$|_test\.[a-z]+$/i;
const NEVER_SOFTEN = new Set(["binary-disguised", "archive-encrypted", "offscreen-code", "bidi-control", "js-obfuscator", "python-obfuscator"]);

export function aggregateEndpoints(scans, limit = 300) {
  const byHost = new Map();
  for (const scan of scans) {
    const inDoc = scan.kind.kind === "doc";
    const inTests = TEST_PATH_RE.test(scan.path);
    for (const hit of scan.endpoints) {
      let ep = byHost.get(hit.host);
      if (!ep) {
        ep = { host: hit.host, risk: hit.risk, flags: [], reasons: [], sample: hit.url, count: 0, inCode: false, onlyTests: true, locations: [] };
        byHost.set(hit.host, ep);
      }
      ep.count++;
      if (!inTests) ep.onlyTests = false;
      if (RISK_RANK[hit.risk] > RISK_RANK[ep.risk]) {
        ep.risk = hit.risk;
        ep.sample = hit.url;
      }
      for (const f of hit.flags) if (!ep.flags.includes(f)) ep.flags.push(f);
      if (!inDoc) {
        // Prefer showing where code uses it over where docs mention it.
        if (!ep.inCode) ep.locations = [];
        ep.inCode = true;
      }
      if (ep.locations.length < 6 && (!inDoc || !ep.inCode)) ep.locations.push({ path: scan.path, line: hit.line });
    }
  }
  const endpoints = [...byHost.values()];
  for (const ep of endpoints) {
    if (ep.flags.length > 1) {
      const specific = ep.flags.filter((f) => f !== "common" && f !== "unrecognized");
      if (specific.length) ep.flags = specific;
    }
    ep.reasons = ep.flags.filter((f) => f !== "common" && FLAG_DESCRIPTIONS[f]).map((f) => FLAG_DESCRIPTIONS[f]);
  }
  endpoints.sort(
    (a, b) => RISK_RANK[b.risk] - RISK_RANK[a.risk] || Number(a.onlyTests) - Number(b.onlyTests) || Number(b.inCode) - Number(a.inCode) || b.count - a.count || a.host.localeCompare(b.host),
  );
  return endpoints.slice(0, limit);
}

export function findingsFor(scan, referenced) {
  const runsAutomatically = referenced.get(scan.path);
  const inTests = TEST_PATH_RE.test(scan.path) && !runsAutomatically;
  const soften = (ind) => (inTests && !NEVER_SOFTEN.has(ind.ruleId) ? lowerSeverity(ind.severity) : ind.severity);
  return reportable(scan.indicators).map((ind) => ({
    file: scan.path,
    severity: soften(ind),
    inTests,
    inSignatures: Boolean(ind.inSignatures),
    category: ind.category,
    ruleId: ind.ruleId,
    title: ind.title,
    line: ind.line || 0,
    snippet: ind.snippet.slice(0, 400),
    destination: ind.destination || "",
    count: ind.count,
    why: ind.why,
    context: runsAutomatically || "",
    kind: scan.kind.kind,
  }));
}

const CATEGORY_PHRASE = {
  data_exfiltration: "sends local data to a remote server",
  credential_theft: "reaches for passwords, keys or tokens",
  remote_code_execution: "downloads code and runs it",
  backdoor: "opens a channel for remote control",
  obfuscation: "hides what part of its code does",
  install_hook: "runs code automatically at install or open time",
  persistence: "sets itself up to run again later",
  evasion: "tampers with security tools or hides its tracks",
  cryptominer: "mines cryptocurrency",
  destructive: "can delete data",
  social_engineering: "pushes the user toward unsafe steps in its docs",
  suspicious_endpoint: "contacts servers that are commonly abused",
  suspicious_binary: "ships opaque binaries or archives",
};
const CORE_THREATS = new Set(["data_exfiltration", "credential_theft", "remote_code_execution", "backdoor", "obfuscation", "evasion"]);

/** Rule-based verdict. No model is involved, so the wording stays cautious. */
export function verdictFor(findings, endpoints) {
  const at = (min) => findings.filter((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[min]);
  const critical = at("critical");
  const high = at("high");
  const medium = at("medium");
  const strongCategories = new Set(high.filter((f) => f.kind !== "doc" && CORE_THREATS.has(f.category)).map((f) => f.category));
  const stealer = high.some((f) => f.ruleId === "combo-credentials-network" || f.ruleId === "combo-clipper");

  let level = "no_threats_found";
  if (critical.length || strongCategories.size >= 2 || stealer) level = "high_risk";
  else if (high.length) level = "suspicious";
  else if (medium.length) level = "low_risk";

  const phrases = [...new Set(high.map((f) => CATEGORY_PHRASE[f.category]).filter(Boolean))].slice(0, 4);
  const servers = endpoints
    .filter((e) => e.inCode && !e.onlyTests && (e.risk === "high" || e.risk === "medium"))
    .slice(0, 4)
    .map((e) => e.host);

  let summary;
  if (level === "no_threats_found") {
    summary =
      "No patterns pointing to data theft, hidden downloads or remote control were found. This is a pattern scan, not a guarantee: a careful author can avoid known patterns.";
  } else {
    const what = phrases.length
      ? `Pattern matches suggest this repository ${phrases.join(", ")}.`
      : `Only lower-severity patterns matched (${medium.length} medium).`;
    const where = servers.length ? ` Flagged servers used in code: ${servers.join(", ")}.` : "";
    const advice = {
      high_risk: " Do not run it until you have read the flagged code.",
      suspicious: " Read the flagged code before running anything.",
      low_risk: " These are often benign; check them against what the project is supposed to do.",
    }[level];
    summary = what + where + advice;
  }
  const reasons = [];
  const seen = new Set();
  for (const f of [...critical, ...high, ...medium]) {
    const key = f.title + f.file;
    if (seen.has(key)) continue;
    seen.add(key);
    reasons.push(`${f.title} (${f.file}${f.line ? ":" + f.line : ""})`);
    if (reasons.length >= 5) break;
  }
  return { level, summary, reasons };
}

export function sortFindings(findings) {
  return findings.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      Number(a.kind === "doc") - Number(b.kind === "doc") ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );
}
