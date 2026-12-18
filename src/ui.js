// Rendering shared by the popup and the full report page.
//
// Everything shown here comes from an untrusted repository, so nodes are
// built with textContent only. Never assign repository data to innerHTML.

export const SEVERITIES = ["critical", "high", "medium", "low"];

export const VERDICT_LABEL = {
  high_risk: "High risk",
  suspicious: "Suspicious",
  low_risk: "Low risk",
  no_threats_found: "No threats found",
};

export const CATEGORY_LABEL = {
  data_exfiltration: "Sends data out",
  credential_theft: "Credential theft",
  remote_code_execution: "Downloads & runs code",
  backdoor: "Backdoor / remote control",
  obfuscation: "Hidden / obfuscated code",
  install_hook: "Runs automatically",
  persistence: "Persistence",
  evasion: "Evasion",
  cryptominer: "Cryptominer",
  destructive: "Destructive",
  social_engineering: "Social engineering",
  suspicious_endpoint: "Suspicious server",
  suspicious_binary: "Opaque binary",
};

/** el("div", {class: "x", title: "y"}, child, "text", ...) */
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value == null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child == null || child === false) continue;
    node.append(child.nodeType ? child : document.createTextNode(String(child)));
  }
  return node;
}

/** replaceChildren that accepts nested arrays and skips null / false. */
export function mount(node, ...children) {
  node.replaceChildren(...children.flat(Infinity).filter((c) => c != null && c !== false));
}

export const badge = (level) => el("span", { class: `badge ${level}` }, level);
export const chip = (text, muted = false) => el("span", { class: "chip" + (muted ? " muted" : "") }, text);

export function formatBytes(n) {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)} MB`;
  if (n >= 1000) return `${Math.round(n / 1000)} KB`;
  return `${n} B`;
}

export function timeAgo(ms) {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  return `${Math.round(s / 3600)} h ago`;
}

export function countBySeverity(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  return counts;
}

export function verdictCard(verdict, { withReasons = true } = {}) {
  return el(
    "section",
    { class: `verdict verdict-${verdict.level}` },
    el("div", { class: "verdict-level" }, VERDICT_LABEL[verdict.level]),
    el("p", { class: "verdict-summary" }, verdict.summary),
    withReasons && verdict.reasons.length ? el("ul", { class: "verdict-reasons" }, verdict.reasons.map((r) => el("li", {}, r))) : null,
  );
}

export function findingCard(f, { compact = false } = {}) {
  const where = f.file + (f.line ? `:${f.line}` : "");
  const head = el(
    "div",
    { class: "finding-head" },
    badge(f.severity),
    el("span", { class: "finding-title" }, f.title),
    compact ? null : chip(CATEGORY_LABEL[f.category] || f.category),
    !compact && f.inTests ? chip("in tests / examples", true) : null,
    !compact && f.inSignatures ? chip("inside a signature list", true) : null,
  );
  if (compact) return el("div", { class: "finding compact" }, head, el("div", { class: "mono muted wrap" }, where));
  return el(
    "div",
    { class: "finding" },
    head,
    el("div", { class: "mono muted wrap" }, where + (f.count > 1 ? `  ·  ${f.count} matches` : "")),
    f.snippet ? el("pre", { class: "code" }, f.snippet) : null,
    el("p", {}, f.why),
    f.context ? el("p", { class: "context" }, f.context) : null,
  );
}

export function endpointRow(e, { compact = false } = {}) {
  const head = el(
    "div",
    { class: "endpoint-head" },
    badge(e.risk),
    el("span", { class: "mono host wrap" }, e.host),
    e.flags.filter((f) => f !== "common").map((f) => chip(f)),
    e.inCode ? null : chip("docs only", true),
    e.onlyTests ? chip("tests / examples only", true) : null,
  );
  if (compact) return el("div", { class: "endpoint compact" }, head);
  const shown = e.locations.slice(0, 3).map((l) => `${l.path}:${l.line}`).join(", ");
  const more = e.count - Math.min(e.locations.length, 3);
  return el(
    "div",
    { class: "endpoint" },
    head,
    e.reasons.length ? el("div", { class: "endpoint-reason" }, e.reasons.join(". ") + ".") : null,
    el("div", { class: "mono muted wrap" }, e.sample),
    el("div", { class: "mono muted wrap" }, shown + (more > 0 ? ` (+${more} more)` : "")),
  );
}

export const STAGE_TEXT = {
  downloading: "Downloading the repository…",
  scanning: "Scanning every file…",
  finishing: "Putting the report together…",
};

export function progressText(state) {
  const base = STAGE_TEXT[state.stage] || "Working…";
  if (!state.files) return base;
  return `${base} ${state.files.toLocaleString()} files, ${formatBytes(state.bytes || 0)}`;
}
