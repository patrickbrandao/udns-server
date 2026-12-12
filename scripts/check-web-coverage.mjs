// Checks the minimum statement coverage of the web interface (specs/002, "Cobertura
// mínima": 70% for web/).
//
// Usage: node scripts/check-web-coverage.mjs <coverage-summary.json>
//
// The summary is the istanbul "json-summary" report, written by `npm run test:coverage`
// in web/ (for example, Vitest with coverage.reporter including "json-summary").
import { readFileSync } from "node:fs";

const MIN_STATEMENTS = 70;

const path = process.argv[2];
if (!path) {
  console.error("usage: node scripts/check-web-coverage.mjs <coverage-summary.json>");
  process.exit(2);
}

let summary;
try {
  summary = JSON.parse(readFileSync(path, "utf8"));
} catch (err) {
  console.error(
    `web coverage: cannot read ${path} (${err.message}); ` +
      'npm run test:coverage must write the istanbul "json-summary" report there',
  );
  process.exit(1);
}

const statements = summary?.total?.statements;
if (!statements || typeof statements.pct !== "number") {
  console.error(`web coverage: ${path} has no total.statements.pct`);
  process.exit(1);
}

// An empty project reports pct as 0 or 100 depending on the tool; with no statements
// there is nothing to cover.
const pct = statements.total === 0 ? 100 : statements.pct;
console.log(`web coverage: ${pct.toFixed(1)}% of statements (minimum ${MIN_STATEMENTS}%)`);
if (pct < MIN_STATEMENTS) {
  console.error(`web coverage: below the minimum of ${MIN_STATEMENTS}%`);
  process.exit(1);
}
