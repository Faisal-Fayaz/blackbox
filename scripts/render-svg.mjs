#!/usr/bin/env node
/**
 * Generate docs/timeline.svg — a deterministic instrument-panel diagram of the
 * demo counterfactual replay and blast radius (zero external fonts/assets).
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import { CassetteReader } from "../src/cassette.js";
import { runCounterfactualReplay } from "../src/replay-engine.js";

const reader = new CassetteReader(resolve(".blackbox/demo/cassette"));
const report = runCounterfactualReplay(reader, resolve("fixtures/demo-intervention.json"));

const colors = {
  unchanged: "#4af699",
  modified: "#f6c44a",
  blocked: "#f66a6a",
  errored: "#f66a6a",
  cascaded_stale: "#c792ea",
};

const rows = report.timeline.filter((r) =>
  ["workspace.snapshot", "mcp.tools_list", "mcp.tool_call", "session.end"].includes(r.kind),
);

const rowH = 38;
const topY = 92;
const height = topY + rows.length * rowH + 66;

const esc = (s) =>
  String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

const rowSvg = rows
  .map((r, i) => {
    const y = topY + i * rowH;
    const c = colors[r.status] ?? "#4af699";
    const label = r.tool ? `${r.kind} · ${r.tool}` : r.kind;
    const badge = r.status.toUpperCase().replace("_", " ");
    const fileTag = r.workspaceChanges?.length ? `Δ ${r.workspaceChanges.map((x) => x.path).join(", ")}` : "";
    const barX = r.status === "unchanged" ? 390 : 410;
    const barW = r.status === "modified" ? 180 : r.status === "blocked" ? 210 : r.status === "cascaded_stale" ? 150 : 90;
    return `
  <g transform="translate(0, ${y})">
    <line x1="24" y1="36" x2="776" y2="36" stroke="#1e2428" stroke-width="1"/>
    <text x="30" y="22" fill="#7d8b93" font-size="11" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">#${String(r.seq).padStart(2, "0")}</text>
    <text x="72" y="22" fill="#e8eef0" font-size="12" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">${esc(label)}</text>
    <rect x="${barX}" y="12" width="${barW}" height="12" fill="${c}" fill-opacity="0.18" stroke="${c}" stroke-width="1"/>
    <text x="642" y="22" fill="${c}" font-size="10" font-weight="600" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">${esc(badge)}</text>
    ${fileTag ? `<text x="275" y="22" fill="#f66a6a" font-size="10" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">${esc(fileTag)}</text>` : ""}
  </g>`;
  })
  .join("");

const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="800" height="${height}" viewBox="0 0 800 ${height}">
  <rect width="800" height="${height}" fill="#0c0e0f"/>
  <rect x="0.5" y="0.5" width="799" height="${height - 1}" fill="none" stroke="#252c31"/>
  <rect x="0" y="0" width="800" height="62" fill="#121517"/>
  <line x1="0" y1="62" x2="800" y2="62" stroke="#252c31"/>
  <rect x="24" y="24" width="8" height="8" fill="#4af699"/>
  <text x="42" y="33" fill="#e8eef0" font-size="13" font-weight="600" letter-spacing="1.2" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">BLACKBOX // COUNTERFACTUAL TIMELINE</text>
  <text x="42" y="49" fill="#8a98a0" font-size="11" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">baseline: ${esc(report.baseline.runId)} · root ${esc(report.baseline.rootHash.slice(0, 12))} · verified</text>
  <text x="776" y="33" text-anchor="end" fill="#f6c44a" font-size="11" font-weight="600" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">DIVERGED @ #${report.firstDivergence?.seq ?? "?"}</text>
  <text x="776" y="49" text-anchor="end" fill="#8a98a0" font-size="10" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">${report.blastRadius.totalImpacted} impacted · ${esc(report.blastRadius.impactedWorkspacePaths.join(", ") || "none")}</text>

  <text x="30" y="82" fill="#6d7c84" font-size="10" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">SEQ</text>
  <text x="72" y="82" fill="#6d7c84" font-size="10" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">EVENT</text>
  <text x="390" y="82" fill="#6d7c84" font-size="10" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">CAUSAL TRACE</text>
  <text x="642" y="82" fill="#6d7c84" font-size="10" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">STATUS</text>
  <line x1="24" y1="88" x2="776" y2="88" stroke="#252c31"/>
  ${rowSvg}
  <rect x="24" y="${height - 46}" width="752" height="28" fill="#121517" stroke="#252c31"/>
  <text x="36" y="${height - 28}" fill="#8a98a0" font-size="10" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">recipe: ${esc(report.recipe.name)} · mod ${report.blastRadius.modified} · blk ${report.blastRadius.blocked} · err ${report.blastRadius.errored} · stale ${report.blastRadius.cascadedStale}</text>
</svg>
`;

mkdirSync(resolve("docs"), { recursive: true });
writeFileSync(resolve("docs/timeline.svg"), svg, "utf8");
process.stdout.write("wrote docs/timeline.svg\n");
