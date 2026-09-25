// Coverage gate (NFR-010): fail when line or branch coverage < 90 %; copy the summary for commit (T-M1-10).
const fs = require("fs");
const path = require("path");
const summary = JSON.parse(fs.readFileSync(path.join(__dirname, "../coverage/coverage-summary.json"), "utf8"));
const total = summary.total;
fs.writeFileSync(
  path.join(__dirname, "../coverage-summary.json"),
  JSON.stringify({ total, generatedBy: "npm run coverage" }, null, 2) + "\n",
);
const lines = total.lines.pct;
const branches = total.branches.pct;
console.log(`coverage: lines ${lines}% branches ${branches}%`);
if (lines < 90 || branches < 90) {
  console.error("coverage gate FAILED (NFR-010 requires >= 90 %)");
  process.exit(1);
}
