// Publish only the stand-alone synthetic report, never a cassette or a local session.
import { copyFileSync, mkdirSync, rmSync } from "node:fs";
import { runDemo } from "../src/demo.js";

const demo = await runDemo();
try {
  mkdirSync("docs/demo", { recursive: true });
  copyFileSync(demo.report, "docs/demo/index.html");
  console.log("Built docs/demo/index.html");
} finally {
  rmSync(demo.root, { recursive: true, force: true });
}
