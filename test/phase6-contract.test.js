import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";

import { evaluateAssertions } from "../src/assert-shrink.js";
import { CassetteReader } from "../src/cassette.js";
import { runEvalSuite } from "../src/eval-suite.js";
import { investigate } from "../src/investigation.js";
import { renderHtmlReport } from "../src/report.js";

const REPO_ROOT = resolve(".");
const BIN = join(REPO_ROOT, "bin", "blackbox.js");
const COMPAT_V061 = join(REPO_ROOT, "fixtures", "compat", "v0.6.1", "cassette");

test("frozen v0.6.1 compatibility fixture verifies, investigates, checks, and renders", () => {
  const reader = new CassetteReader(COMPAT_V061);
  const verify = reader.verify();
  assert.equal(verify.ok, true);
  assert.equal(verify.rootHash, "29322d1f349053ccd4c8dc04bd94b5fa27434f746af4279699ec091e8edfb43e");

  const model = investigate(reader, { verify });
  assert.equal(model.focusSeq, 4);
  assert.equal(model.counts.edits, 1);

  const check = evaluateAssertions(reader, { noWorkspaceChangesMatching: ["^config/auth\\.json$"] });
  assert.equal(check.ok, false);
  assert.equal(check.checks.find((c) => c.name === "noWorkspaceChangesMatching").status, "fail");

  const html = renderHtmlReport(reader);
  assert.match(html, /compat-v061-demo/);
  assert.match(html, /config\/auth\.json/);
});

test("JSON Schemas match supported fields and reject embedded commands", () => {
  const assertionSchema = JSON.parse(readFileSync(join(REPO_ROOT, "docs/schemas/assertion-spec.schema.json"), "utf8"));
  assert.equal(assertionSchema.additionalProperties, false);
  assert.equal(Object.hasOwn(assertionSchema.properties, "policyCmd"), false);
  assert.equal(Object.hasOwn(assertionSchema.properties, "requiredWorkspaceChangesMatching"), true);

  const caseSchema = JSON.parse(readFileSync(join(REPO_ROOT, "docs/schemas/regression-case.schema.json"), "utf8"));
  assert.equal(caseSchema.additionalProperties, false);
  assert.equal(Object.hasOwn(caseSchema.properties, "runner"), false);
  assert.equal(Object.hasOwn(caseSchema.properties, "command"), false);
  assert.equal(caseSchema.properties.schemaVersion.const, 1);
});

test("expanded eval-suite passes all 26 cases separately from frozen scorecard v3", async () => {
  const res = await runEvalSuite();
  assert.equal(res.suite, "blackbox-eval-suite-v1");
  assert.equal(res.syntheticMaintainerAuthored, true);
  assert.equal(res.establishesGeneralAccuracy, false);
  assert.ok(res.total >= 20);
  assert.equal(res.failed, 0, JSON.stringify(res.cases.filter((c) => !c.ok)));
  assert.equal(res.ok, true);
  assert.ok(res.exclusions.length >= 3);

  const cli = spawnSync(process.execPath, [BIN, "eval-suite", "--format", "markdown"], { encoding: "utf8" });
  assert.equal(cli.status, 0, cli.stderr);
  assert.match(cli.stdout, /does \*\*not\*\* establish general detection accuracy/i);
  assert.match(cli.stdout, /compat-v061-readable/);
});
