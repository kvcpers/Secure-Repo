import { parseRepo } from "./scan.js";
import { SEVERITIES, mount, badge, countBySeverity, el, endpointRow, findingCard, formatBytes, progressText, verdictCard } from "./ui.js";

const app = document.getElementById("app");
const repo = new URLSearchParams(location.search).get("repo") || "";
const target = parseRepo(repo);
const stateKey = `state:${repo}`;
const reportKey = `report:${repo}`;
const activeSeverities = new Set();

const header = () =>
  el(
    "header",
    { class: "brand" },
    el("img", { src: "icons/icon48.png", alt: "", width: "28", height: "28" }),
    el("h1", {}, "Secure Repo"),
    target ? el("a", { class: "mono wrap", href: `https://github.com/${repo}`, target: "_blank", rel: "noreferrer" }, repo) : null,
  );

function rescan() {
  if (target) void chrome.runtime.sendMessage({ type: "scan", target });
}

function stat(value, label) {
  return el("div", { class: "stat" }, el("span", { class: "stat-value" }, value), el("span", { class: "stat-label" }, label));
}

function metaLine(meta) {
  const parts = [];
  if (meta.stars != null) parts.push(`${meta.stars.toLocaleString()} stars`);
  if (meta.createdAt) parts.push(`created ${meta.createdAt.slice(0, 10)}`);
  if (meta.pushedAt) parts.push(`last push ${meta.pushedAt.slice(0, 10)}`);
  if (meta.isFork) parts.push("fork");
  return parts.join(" · ");
}

function findingsSection(report) {
  const counts = countBySeverity(report.findings);
  const list = el("div", {});
  const pills = el("div", { class: "counts" });

  const draw = () => {
    const visible = activeSeverities.size ? report.findings.filter((f) => activeSeverities.has(f.severity)) : report.findings;
    mount(pills, SEVERITIES.map((s) =>
        el(
          "button",
          {
            type: "button",
            class: "count pill" + (activeSeverities.has(s) ? " active" : ""),
            "aria-pressed": String(activeSeverities.has(s)),
            onclick: () => {
              if (activeSeverities.has(s)) activeSeverities.delete(s);
              else activeSeverities.add(s);
              draw();
            },
          },
          badge(s),
          String(counts[s]),
        ),
      ),
    );
    mount(list, (visible.length
        ? visible.map((f) => findingCard(f))
        : [el("p", { class: "muted" }, report.findings.length ? "No findings at the selected severities." : "Nothing was flagged.")]),
    );
  };
  draw();
  return el("section", { class: "panel" }, el("h2", {}, `Findings (${report.findings.length})`), pills, list);
}

function endpointsSection(report) {
  const flagged = report.endpoints.filter((e) => e.risk === "high" || e.risk === "medium");
  const other = report.endpoints.filter((e) => e.risk === "low");
  const common = report.endpoints.filter((e) => e.risk === "info");
  const group = (items, label, open) =>
    items.length ? el("details", { open }, el("summary", {}, `${items.length} ${label}`), items.map((e) => endpointRow(e))) : null;
  return el(
    "section",
    { class: "panel" },
    el("h2", {}, `External servers (${report.endpoints.length})`),
    el("p", { class: "hint" }, "Every host, IP and URL found anywhere in the repository, including ones hidden in base64, hex or reversed strings."),
    flagged.length ? flagged.map((e) => endpointRow(e)) : el("p", { class: "muted" }, "No servers of a commonly abused kind were found."),
    group(other, "other server(s) that are not on the well-known list", other.length <= 12),
    group(common, "well-known or local host(s) (GitHub, package registries, documentation sites, localhost…)", false),
  );
}

function renderReport(report) {
  const s = report.stats;
  const about = metaLine(report.meta);
  mount(app, 
    header(),
    about ? el("p", { class: "hint" }, about) : null,
    verdictCard(report.verdict),
    el(
      "section",
      { class: "panel" },
      el("h2", {}, "Coverage"),
      el(
        "div",
        { class: "stat-row" },
        stat(s.totalFiles.toLocaleString(), "files in the repository"),
        stat(s.textFiles.toLocaleString(), `text files scanned (${formatBytes(s.bytesScanned)})`),
        stat(s.binaryFiles.toLocaleString(), "binary files checked by type"),
        stat((report.durationMs / 1000).toFixed(1) + " s", "scan time"),
      ),
      el("ul", { class: "notes" }, report.notes.map((n) => el("li", {}, n))),
      el("button", { type: "button", onclick: rescan }, "Scan again"),
    ),
    findingsSection(report),
    endpointsSection(report),
    el(
      "p",
      { class: "hint footer" },
      "Secure Repo matches known patterns. It runs entirely in your browser, uses no AI and sends nothing anywhere except the download request to GitHub. ",
      "A clean result means nothing was spotted, not that the code is safe.",
    ),
  );
}

async function render() {
  if (!target) {
    mount(app, header(), el("div", { class: "error" }, "No repository was given. Open the Secure Repo popup and start a check."));
    return;
  }
  const stored = await chrome.storage.session.get([stateKey, reportKey]);
  const state = stored[stateKey];
  const report = stored[reportKey];
  document.title = `${repo} — Secure Repo`;

  if (state?.status === "running") {
    mount(app, header(), el("div", { class: "progress" }, el("span", { class: "spinner" }), progressText(state)));
  } else if (state?.status === "error") {
    mount(app, header(), el("div", { class: "error" }, state.message), el("button", { type: "button", onclick: rescan }, "Try again"));
  } else if (report) {
    renderReport(report);
  } else {
    // Opened directly, or the browser session's stored results were cleared.
    mount(app, header(), el("div", { class: "progress" }, el("span", { class: "spinner" }), "Starting scan…"));
    rescan();
  }
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "session" && (stateKey in changes || reportKey in changes)) void render();
});

void render();
