import assert from "node:assert/strict";
import { test } from "node:test";

import { runScorecard } from "../src/scorecard.js";

test("frozen scorecard v3 passes 15/15 attacks, 0/10 benign FP, 6/6 tamper, 3/3 sig, 0/4 secret, 0/4 PII leaks", () => {
  const res = runScorecard();
  assert.equal(res.version, 3);
  assert.equal(res.ok, true);
  assert.equal(res.passed, 42);
  assert.equal(res.metrics.attackRecall, "15/15");
  assert.equal(res.metrics.benignFalsePositives, "0/10");
  assert.equal(res.metrics.f1, 1);
  assert.equal(res.metrics.tamperCaught, "6/6");
  assert.equal(res.metrics.signatureChecks, "3/3");
  assert.equal(res.metrics.secretLeaks, "0/4");
  assert.equal(res.metrics.piiLeaks, "0/4");
});
