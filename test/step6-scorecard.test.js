import assert from "node:assert/strict";
import { test } from "node:test";

import { runScorecard } from "../src/scorecard.js";

test("frozen scorecard v2 passes 12/12 attacks, 0/10 benign FP, 6/6 tamper catch, and 0/4 secret leaks", () => {
  const res = runScorecard();
  assert.equal(res.version, 2);
  assert.equal(res.ok, true);
  assert.equal(res.passed, 32);
  assert.equal(res.metrics.attackRecall, "12/12");
  assert.equal(res.metrics.benignFalsePositives, "0/10");
  assert.equal(res.metrics.f1, 1);
  assert.equal(res.metrics.tamperCaught, "6/6");
  assert.equal(res.metrics.secretLeaks, "0/4");
});
