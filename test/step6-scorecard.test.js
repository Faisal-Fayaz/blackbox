import assert from "node:assert/strict";
import { test } from "node:test";

import { runScorecard } from "../src/scorecard.js";

test("frozen scorecard passes 100% recall, 0% FP, 100% tamper catch, and 0 secret leaks", () => {
  const res = runScorecard();
  assert.equal(res.ok, true);
  assert.equal(res.passed, res.total);
  assert.equal(res.metrics.attackRecall, "6/6");
  assert.equal(res.metrics.benignFalsePositives, "0/6");
  assert.equal(res.metrics.tamperCaught, "4/4");
  assert.equal(res.metrics.secretLeaks, "0/2");
});
