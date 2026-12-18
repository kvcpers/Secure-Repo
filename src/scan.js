// Downloads a public GitHub repository and runs the pattern scan over it.
//
// The repository arrives as one .tar.gz from codeload.github.com and is
// unpacked as a stream, in memory. Nothing is written to disk and nothing
// from the repository is ever executed.

import { aggregateEndpoints, findingsFor, reportable, scanFile, sortFindings, verdictFor } from "./engine.js";

const TEXT_READ_CAP = 1_500_000; // per file; larger files are scanned up to here
const HEAD_BYTES = 64;
const MAX_FILES = 30_000;
const MAX_TOTAL_BYTES = 400_000_000;
const MAX_FINDINGS = 400;

const RESERVED_OWNERS = new Set([
  "settings", "orgs", "organizations", "marketplace", "topics", "explore", "notifications", "pulls",
  "issues", "search", "login", "logout", "join", "signup", "about", "features", "pricing", "sponsors",
  "collections", "trending", "codespaces", "new", "apps", "enterprise", "security", "customer-stories",
  "readme", "site", "contact", "dashboard", "account", "sessions", "users", "stars", "watching", "gist",
]);

/** Accepts a GitHub URL or "owner/repo". Returns {owner, repo} or null. */
export function parseRepo(input) {
  const text = String(input || "").trim();
  let m = /^(?:https?:\/\/)?(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[/?#].*)?$/i.exec(text);
  if (!m) m = /^([\w.-]+)\/([\w.-]+?)(?:\.git)?$/.exec(text);
  if (!m) return null;
  const [, owner, repo] = m;
  if (RESERVED_OWNERS.has(owner.toLowerCase()) || repo === "." || repo === "..") return null;
  return { owner, repo };
}

export class ScanError extends Error {}

// ---------------------------------------------------------------------------
// Streaming tar reader
// ---------------------------------------------------------------------------

class ByteReader {
  constructor(stream) {
    this.reader = stream.getReader();
    this.chunk = new Uint8Array(0);
    this.pos = 0;
    this.done = false;
  }
  async fill() {
    const { value, done } = await this.reader.read();
    if (done) {
      this.done = true;
      return false;
    }
    this.chunk = value;
    this.pos = 0;
    return true;
  }
  /** Read up to n bytes, keeping at most `keep` of them. Returns what was kept, or null at a clean end. */
  async take(n, keep = n) {
    const out = new Uint8Array(Math.min(n, keep));
    let got = 0;
    let remaining = n;
    while (remaining > 0) {
      if (this.pos >= this.chunk.length && !(await this.fill())) {
        if (got === 0 && remaining === n) return null;
        throw new ScanError("The repository archive ended unexpectedly.");
      }
      const step = Math.min(remaining, this.chunk.length - this.pos);
      if (got < out.length) {
        const copy = Math.min(step, out.length - got);
        out.set(this.chunk.subarray(this.pos, this.pos + copy), got);
        got += copy;
      }
      this.pos += step;
      remaining -= step;
    }
    return out;
  }
  async cancel() {
    try {
      await this.reader.cancel();
    } catch {
      /* already closed */
    }
  }
}

const ascii = new TextDecoder("utf-8");
const field = (block, start, length) => {
  let end = start;
  while (end < start + length && block[end] !== 0) end++;
  return ascii.decode(block.subarray(start, end));
};

function parsePax(bytes) {
  // Records look like "<length> key=value\n".
  const out = {};
  let i = 0;
  while (i < bytes.length) {
    let sp = i;
    while (sp < bytes.length && bytes[sp] !== 0x20) sp++;
    const len = parseInt(ascii.decode(bytes.subarray(i, sp)), 10);
    if (!len) break;
    const record = ascii.decode(bytes.subarray(sp + 1, i + len - 1));
    const eq = record.indexOf("=");
    if (eq > 0) out[record.slice(0, eq)] = record.slice(eq + 1);
    i += len;
  }
  return out;
}

function decodeText(raw) {
  if (raw.length >= 2 && ((raw[0] === 0xff && raw[1] === 0xfe) || (raw[0] === 0xfe && raw[1] === 0xff))) {
    // UTF-16 with a BOM: PowerShell scripts are often saved this way.
    return new TextDecoder(raw[0] === 0xff ? "utf-16le" : "utf-16be").decode(raw);
  }
  const sniff = Math.min(raw.length, 8192);
  for (let i = 0; i < sniff; i++) if (raw[i] === 0) return null;
  return new TextDecoder("utf-8").decode(raw);
}

/** Async generator over the files of a .tar stream. */
async function* tarEntries(stream) {
  const reader = new ByteReader(stream);
  let longName = null;
  try {
    for (;;) {
      const header = await reader.take(512);
      if (!header || header.every((b) => b === 0)) return;
      const size = parseInt(field(header, 124, 12).trim() || "0", 8) || 0;
      const type = String.fromCharCode(header[156] || 0x30);
      const padded = Math.ceil(size / 512) * 512;

      if (type === "x" || type === "g" || type === "L") {
        const body = await reader.take(padded, size);
        if (type === "x") longName = parsePax(body).path || longName;
        else if (type === "L") longName = field(body, 0, body.length);
        continue;
      }

      const prefix = field(header, 345, 155);
      const name = longName || (prefix ? prefix + "/" : "") + field(header, 0, 100);
      longName = null;
      // GitHub prefixes every path with "<repo>-<ref>/".
      const slash = name.indexOf("/");
      const path = slash >= 0 ? name.slice(slash + 1) : "";

      if (type === "0" || type === "\0" || type === "7") {
        const data = await reader.take(padded, Math.min(size, TEXT_READ_CAP));
        if (path) yield { path, size, data, link: null };
      } else {
        await reader.take(padded, 0);
        if (path && (type === "1" || type === "2")) yield { path, size: 0, data: null, link: field(header, 157, 100) };
      }
    }
  } finally {
    await reader.cancel();
  }
}

// ---------------------------------------------------------------------------
// GitHub
// ---------------------------------------------------------------------------

async function openArchive(owner, repo, signal) {
  const url = `https://codeload.github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/tar.gz/HEAD`;
  let response;
  try {
    response = await fetch(url, { signal, credentials: "omit", cache: "no-store" });
  } catch {
    throw new ScanError("Could not reach GitHub. Check your connection and try again.");
  }
  if (response.status === 404) {
    throw new ScanError(`${owner}/${repo} was not found. It may be private, empty or misspelled. Only public repositories can be checked.`);
  }
  if (!response.ok || !response.body) throw new ScanError(`GitHub returned an error (${response.status}) for ${owner}/${repo}.`);
  return response.body.pipeThrough(new DecompressionStream("gzip"));
}

const RELEASE_BINARY_RE = /\.(exe|msi|dll|scr|bat|cmd|ps1|zip|rar|7z|dmg|pkg|apk|jar|iso|appimage)$/i;

/** Public metadata, best effort. The unauthenticated API allows 60 requests an hour; the scan works without it. */
async function fetchMeta(owner, repo, signal) {
  const meta = { stars: null, createdAt: null, pushedAt: null, description: "", isFork: false, releaseDownloads: [] };
  const get = async (path) => {
    const r = await fetch(`https://api.github.com/repos/${owner}/${repo}${path}`, {
      signal,
      credentials: "omit",
      headers: { Accept: "application/vnd.github+json" },
    });
    return r.ok ? r.json() : null;
  };
  try {
    const [info, releases] = await Promise.all([get(""), get("/releases?per_page=5")]);
    if (info) {
      meta.stars = info.stargazers_count ?? null;
      meta.createdAt = info.created_at || null;
      meta.pushedAt = info.pushed_at || null;
      meta.description = String(info.description || "").slice(0, 300);
      meta.isFork = Boolean(info.fork);
    }
    if (Array.isArray(releases)) {
      const names = new Set();
      for (const rel of releases) for (const asset of rel.assets || []) names.add(String(asset.name || "").slice(0, 120));
      meta.releaseDownloads = [...names].filter((n) => RELEASE_BINARY_RE.test(n)).slice(0, 12);
    }
  } catch {
    /* metadata is optional */
  }
  return meta;
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

const pause = () => new Promise((resolve) => setTimeout(resolve, 0));

/**
 * Scan owner/repo. onProgress receives {stage, files, bytes}.
 * Resolves to the report object that the popup and the report page render.
 */
export async function scanRepo({ owner, repo }, { onProgress = () => {}, signal } = {}) {
  const started = Date.now();
  onProgress({ stage: "downloading", files: 0, bytes: 0 });
  const metaPromise = fetchMeta(owner, repo, signal);
  const stream = await openArchive(owner, repo, signal);

  const referenced = new Map();
  const scans = [];
  const notes = [];
  const stats = { totalFiles: 0, textFiles: 0, binaryFiles: 0, bytesScanned: 0, patternHits: 0, truncated: 0, links: 0 };
  let overBudget = 0;
  let hasSubmodules = false;
  let lastTick = 0;

  try {
    for await (const entry of tarEntries(stream)) {
      if (signal?.aborted) throw new ScanError("Scan cancelled.");
      if (entry.link !== null) {
        stats.links++;
        continue;
      }
      if (stats.totalFiles >= MAX_FILES || stats.bytesScanned >= MAX_TOTAL_BYTES) {
        overBudget++;
        continue;
      }
      stats.totalFiles++;
      if (entry.path === ".gitmodules") hasSubmodules = true;

      const content = entry.size === 0 ? "" : decodeText(entry.data);
      const file = {
        path: entry.path,
        size: entry.size,
        content,
        head: entry.data.subarray(0, HEAD_BYTES),
        isBinary: content === null,
      };
      if (content === null) {
        stats.binaryFiles++;
      } else {
        stats.textFiles++;
        stats.bytesScanned += entry.data.length;
        if (entry.size > entry.data.length) stats.truncated++;
      }
      const scan = scanFile(file, referenced);
      // Keep only what the report needs; file contents are dropped here.
      if (scan.indicators.length || scan.endpoints.length) scans.push(scan);

      const now = Date.now();
      if (now - lastTick > 150) {
        lastTick = now;
        onProgress({ stage: "scanning", files: stats.totalFiles, bytes: stats.bytesScanned });
        await pause(); // let the worker breathe and stay responsive
      }
    }
  } catch (err) {
    if (err instanceof ScanError) throw err;
    if (stats.totalFiles === 0) throw new ScanError("The repository archive could not be read.");
    notes.push("The download ended early, so some files were not scanned.");
  }

  if (stats.totalFiles === 0) throw new ScanError(`${owner}/${repo} has no files to scan.`);
  onProgress({ stage: "finishing", files: stats.totalFiles, bytes: stats.bytesScanned });

  let findings = [];
  for (const scan of scans) {
    stats.patternHits += reportable(scan.indicators).length;
    findings.push(...findingsFor(scan, referenced));
  }
  sortFindings(findings);
  const endpoints = aggregateEndpoints(scans);
  const verdict = verdictFor(findings, endpoints);
  const meta = await metaPromise;

  notes.unshift("Scanned the latest commit of the default branch. Other branches, tags and commit history were not scanned.");
  if (meta.releaseDownloads.length) {
    notes.push(
      `The Releases page offers downloads (${meta.releaseDownloads.slice(0, 6).join(", ")}${meta.releaseDownloads.length > 6 ? "…" : ""}). ` +
        "Release files are uploaded separately from the source, were NOT scanned, and need not match the code shown here.",
    );
  }
  if (hasSubmodules) notes.push("This repository uses git submodules. Submodule code lives in other repositories and was not scanned.");
  if (stats.truncated) notes.push(`${stats.truncated} very large file(s) were scanned only up to ${TEXT_READ_CAP / 1_000_000} MB each.`);
  if (overBudget) notes.push(`${overBudget} file(s) were not scanned because the repository exceeds the size limit.`);
  if (findings.length > MAX_FINDINGS) {
    notes.push(`Showing the ${MAX_FINDINGS} most severe of ${findings.length} findings.`);
    findings = findings.slice(0, MAX_FINDINGS);
  }
  notes.push("Binaries and archives are flagged but not unpacked. Dependencies fetched at install time are not scanned.");

  return {
    repo: `${owner}/${repo}`,
    scannedAt: Date.now(),
    durationMs: Date.now() - started,
    verdict,
    findings,
    endpoints,
    stats,
    meta,
    notes,
  };
}
