import { execFileSync } from "node:child_process";
import { accessSync, constants, existsSync, mkdirSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";

import { listCassettes } from "./cassette.js";

function checkBinary(name, args = ["--version"]) {
  try {
    const out = execFileSync(name, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 3000,
    }).trim().split("\n")[0];
    return { ok: true, detail: out || "found" };
  } catch {
    return { ok: false, detail: "not found on PATH" };
  }
}

export function runDoctor(options = {}) {
  const runsRoot = resolve(options.rootDir ?? join(process.cwd(), ".blackbox", "runs"));
  const checks = [];

  const nodeMajor = Number(process.versions.node.split(".")[0]);
  checks.push({
    name: "node",
    required: true,
    ok: nodeMajor >= 22,
    detail: `v${process.versions.node}${nodeMajor >= 22 ? "" : " (requires >= 22)"}`,
  });

  const git = checkBinary("git", ["--version"]);
  checks.push({ name: "git (git-aware snapshots)", required: false, ok: git.ok, detail: git.detail });

  for (const [tool, args] of [
    ["tooldrift", ["--help"]],
    ["toolwall", ["--help"]],
    ["canary", ["--help"]],
  ]) {
    const found = checkBinary(tool, args);
    checks.push({ name: `interop:${tool}`, required: false, ok: found.ok, detail: found.ok ? "available" : "optional (not on PATH)" });
  }

  let writable = false;
  let writeDetail = "";
  let createdProbe = false;
  try {
    const existed = existsSync(runsRoot);
    if (!existed) {
      mkdirSync(runsRoot, { recursive: true });
      createdProbe = true;
    }
    accessSync(runsRoot, constants.W_OK);
    writable = true;
    const count = listCassettes(runsRoot).length;
    writeDetail = `${runsRoot} (${count} cassette(s))`;
    if (createdProbe) rmSync(runsRoot, { recursive: true, force: true });
  } catch (err) {
    writeDetail = err.message;
  }
  checks.push({ name: "runs-dir", required: true, ok: writable, detail: writeDetail });

  const ok = checks.filter((c) => c.required).every((c) => c.ok);
  return { ok, checks };
}

export function formatDoctorText(res) {
  const lines = [`blackbox doctor — ${res.ok ? "OK" : "ISSUES FOUND"}`];
  for (const c of res.checks) {
    const tag = c.ok ? "OK  " : c.required ? "FAIL" : "OPT ";
    lines.push(`  [${tag}] ${c.name.padEnd(26)} ${c.detail}`);
  }
  return lines.join("\n");
}
