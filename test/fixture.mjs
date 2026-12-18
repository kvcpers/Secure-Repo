// Runs the engine over a local folder: node test/fixture.mjs <dir>
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { aggregateEndpoints, findingsFor, scanFile, sortFindings, verdictFor } from "../src/engine.js";

const root = process.argv[2];
const walk = (dir) => readdirSync(dir).flatMap((n) => {
  const p = join(dir, n);
  return statSync(p).isDirectory() ? (n === ".git" || n === "node_modules" ? [] : walk(p)) : [p];
});
const referenced = new Map();
const t = Date.now();
const scans = walk(root).map((p) => {
  const raw = new Uint8Array(readFileSync(p));
  const binary = raw.subarray(0, 8192).includes(0);
  return scanFile({ path: relative(root, p), size: raw.length, content: binary ? null : new TextDecoder().decode(raw), head: raw.subarray(0, 64), isBinary: binary }, referenced);
});
const findings = sortFindings(scans.flatMap((s) => findingsFor(s, referenced)));
const endpoints = aggregateEndpoints(scans);
console.log(`${scans.length} files, ${Date.now() - t} ms`);
for (const f of findings) if (f.severity !== "low" || process.argv.includes("-v")) console.log(`  ${f.severity.padEnd(8)} ${f.category.padEnd(22)} ${f.file}:${f.line} ${f.title}`);
for (const e of endpoints) if (e.risk !== "info") console.log(`  EP ${e.risk.padEnd(6)} ${e.host} [${e.flags}] ${e.sample}`);
console.log(verdictFor(findings, endpoints));
