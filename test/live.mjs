// Scans real public repositories: node test/live.mjs owner/repo ...
import { parseRepo, scanRepo } from "../src/scan.js";
for (const arg of process.argv.slice(2)) {
  try {
    const r = await scanRepo(parseRepo(arg));
    const bySev = {}; for (const f of r.findings) bySev[f.severity] = (bySev[f.severity] || 0) + 1;
    console.log(`\n${r.repo}: ${r.verdict.level} in ${r.durationMs} ms`, JSON.stringify(r.stats), JSON.stringify(bySev), `stars=${r.meta.stars}`, `report=${JSON.stringify(r).length}B`);
    for (const f of r.findings.filter((f) => f.severity === "high" || f.severity === "critical").slice(0, 12)) console.log(`   ${f.severity} ${f.file}:${f.line} ${f.title} | ${f.snippet.slice(0, 70)}`);
    console.log("   flagged servers:", r.endpoints.filter((e) => e.risk === "high" || e.risk === "medium").map((e) => `${e.host}${e.inCode ? "" : "(docs)"}`).slice(0, 12).join(", "));
  } catch (e) { console.log(`\n${arg}: ERROR ${e.message}`); }
}
