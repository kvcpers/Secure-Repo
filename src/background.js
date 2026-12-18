// Service worker: runs scans so they survive the popup closing, and publishes
// progress and results through chrome.storage.session.
//
//   state:<owner/repo>   {status: "running" | "done" | "error", stage, files, bytes, message}
//   report:<owner/repo>  the finished report
//   recent               repos with a stored report, newest first

import { ScanError, scanRepo } from "./scan.js";

const MAX_STORED_REPORTS = 6;
const running = new Set();

const stateKey = (repo) => `state:${repo}`;
const reportKey = (repo) => `report:${repo}`;

async function remember(repo) {
  const { recent = [] } = await chrome.storage.session.get("recent");
  const next = [repo, ...recent.filter((r) => r !== repo)];
  const dropped = next.slice(MAX_STORED_REPORTS);
  if (dropped.length) await chrome.storage.session.remove(dropped.flatMap((r) => [reportKey(r), stateKey(r)]));
  await chrome.storage.session.set({ recent: next.slice(0, MAX_STORED_REPORTS) });
}

async function run(target) {
  const repo = `${target.owner}/${target.repo}`;
  if (running.has(repo)) return;
  running.add(repo);
  const setState = (state) => chrome.storage.session.set({ [stateKey(repo)]: { ...state, updatedAt: Date.now() } });
  try {
    await setState({ status: "running", stage: "downloading", files: 0, bytes: 0 });
    const report = await scanRepo(target, {
      onProgress: (p) => void setState({ status: "running", ...p }),
    });
    await chrome.storage.session.set({ [reportKey(repo)]: report });
    await remember(repo);
    await setState({ status: "done" });
  } catch (err) {
    const message = err instanceof ScanError ? err.message : "The scan failed unexpectedly. Try again.";
    if (!(err instanceof ScanError)) console.error(err);
    await setState({ status: "error", message });
  } finally {
    running.delete(repo);
  }
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type !== "scan" || !message.target?.owner || !message.target?.repo) return false;
  // Not awaited: the reply only confirms the scan was accepted. Keeping the
  // promise referenced holds the worker open until the scan finishes.
  const job = run(message.target);
  sendResponse({ accepted: true });
  job.catch(() => {});
  return false;
});
