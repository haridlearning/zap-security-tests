const { execSync } = require("child_process");
const path = require("path");
const fs = require("fs");

/**
 * Baseline Scan — passive scan only, no active attacks.
 * Safe to run against production. Checks for common misconfigurations.
 *
 * Uses: OWASP ZAP Docker image in baseline mode.
 */

const TARGET_URL = process.env.TARGET_URL || "http://localhost:3000";
const REPORTS_DIR = path.resolve(__dirname, "../../reports");
const CONFIGS_DIR = path.resolve(__dirname, "../../configs");

// Ensure reports directory exists
if (!fs.existsSync(REPORTS_DIR)) {
  fs.mkdirSync(REPORTS_DIR, { recursive: true });
}

const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
const reportName = `baseline-${timestamp}`;

const dockerCommand = [
  "docker run --rm",
  `--network=host`,
  `-v ${path.resolve(__dirname, "../..")}:/zap/wrk:rw`,
  "-t ghcr.io/zaproxy/zaproxy:stable",
  "zap-baseline.py",
  `-t ${TARGET_URL}`,
  `-c configs/baseline-rules.conf`,
  `-J reports/${reportName}.json`,
  `-r reports/${reportName}.html`,
  "--auto",
].join(" ");

console.log(`Running baseline scan against: ${TARGET_URL}`);
console.log(`Report: reports/${reportName}.html\n`);

try {
  execSync(dockerCommand, { stdio: "inherit" });
  console.log("\nBaseline scan completed successfully.");
  process.exit(0);
} catch (error) {
  // ZAP returns non-zero exit codes for warnings/failures
  // Exit code 1 = WARN, 2 = FAIL
  console.log(`\nBaseline scan completed with exit code: ${error.status}`);
  process.exit(error.status);
}
