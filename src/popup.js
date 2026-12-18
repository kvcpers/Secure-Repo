import { parseRepo } from "./scan.js";
import { SEVERITIES, mount, badge, countBySeverity, el, endpointRow, findingCard, progressText, timeAgo, verdictCard } from "./ui.js";

const $ = (id) => document.getElementById(id);
const currentButton = $("check-current");
const currentHint = $("current-hint");
const form = $("check-form");
const input = $("repo-input");
const status = $("status");
const result = $("result");

let watching = null; // "owner/repo" currently shown

const stateKey = (repo) => `state:${repo}`;
const reportKey = (repo) => `report:${repo}`;

function showStatus(node) {
  mount(status, (node ? [node] : []));
}

function setBusy(busy) {
  for (const control of form.querySelectorAll("input, button")) control.disabled = busy;
  currentButton.disabled = busy || !currentButton.dataset.repo;
}

function openReport(repo) {
  chrome.tabs.create({ url: chrome.runtime.getURL(`report.html?repo=${encodeURIComponent(repo)}`) });
}

function renderReport(report) {
  const counts = countBySeverity(report.findings);
  const flagged = report.endpoints.filter((e) => (e.risk === "high" || e.risk === "medium") && !e.onlyTests);
  const top = report.findings.filter((f) => f.severity !== "low").slice(0, 4);

  mount(result, 
    el("div", { class: "result-head" }, el("span", { class: "mono wrap" }, report.repo), el("span", { class: "muted" }, timeAgo(report.scannedAt))),
    verdictCard(report.verdict, { withReasons: false }),
    el(
      "div",
      { class: "counts" },
      SEVERITIES.map((s) => el("span", { class: "count" }, badge(s), String(counts[s]))),
    ),
    el("p", { class: "hint" }, `${report.stats.totalFiles.toLocaleString()} files scanned · ${report.endpoints.length} external servers found`),
    top.length ? el("h2", {}, "Top findings") : null,
    top.map((f) => findingCard(f, { compact: true })),
    flagged.length ? el("h2", {}, "Flagged servers") : null,
    flagged.slice(0, 4).map((e) => endpointRow(e, { compact: true })),
    el("button", { class: "primary", type: "button", onclick: () => openReport(report.repo) }, "Open full report"),
  );
}

async function render(repo) {
  const stored = await chrome.storage.session.get([stateKey(repo), reportKey(repo)]);
  if (watching !== repo) return;
  const state = stored[stateKey(repo)];
  const report = stored[reportKey(repo)];

  if (state?.status === "running") {
    setBusy(true);
    mount(result);
    showStatus(el("div", { class: "progress" }, el("span", { class: "spinner" }), progressText(state)));
    return;
  }
  setBusy(false);
  if (state?.status === "error") {
    mount(result);
    showStatus(el("div", { class: "error" }, state.message));
    return;
  }
  showStatus(null);
  if (report) renderReport(report);
}

async function start(target) {
  const repo = `${target.owner}/${target.repo}`;
  watching = repo;
  setBusy(true);
  mount(result);
  showStatus(el("div", { class: "progress" }, el("span", { class: "spinner" }), progressText({ stage: "downloading" })));
  try {
    await chrome.runtime.sendMessage({ type: "scan", target });
  } catch {
    setBusy(false);
    showStatus(el("div", { class: "error" }, "Could not start the scan. Reload the extension and try again."));
  }
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "session" || !watching) return;
  if (stateKey(watching) in changes || reportKey(watching) in changes) void render(watching);
});

currentButton.addEventListener("click", () => {
  const target = parseRepo(currentButton.dataset.repo);
  if (target) void start(target);
});

form.addEventListener("submit", (event) => {
  event.preventDefault();
  const target = parseRepo(input.value);
  if (!target) {
    showStatus(el("div", { class: "error" }, "Enter a GitHub repository link, like https://github.com/owner/repo"));
    return;
  }
  void start(target);
});

async function init() {
  let target = null;
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    target = parseRepo(tab?.url);
  } catch {
    /* no access to this tab */
  }
  if (target) {
    const repo = `${target.owner}/${target.repo}`;
    currentButton.dataset.repo = repo;
    currentButton.disabled = false;
    currentHint.textContent = repo;
    // Show an earlier result, or a scan still running, for the repo on screen.
    watching = repo;
    await render(repo);
  } else {
    currentHint.textContent = "Open a GitHub repository page to use this button.";
    input.focus();
  }
}

void init();
