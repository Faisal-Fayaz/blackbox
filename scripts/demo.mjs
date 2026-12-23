#!/usr/bin/env node
// Fixed-path fixture for CI and the source-only SVG generator.
import { mkdirSync } from "node:fs";
import { runDemo } from "../src/demo.js";

mkdirSync(".blackbox", { recursive: true });
const { report } = await runDemo({ fixtureDir: ".blackbox/demo" });
console.log(report);
