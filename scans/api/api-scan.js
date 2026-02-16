const { execSync } = require("child_process");
const path = require("path");
const fs = require("fs");

/**
 * API Scan — tests API endpoints using OpenAPI/Swagger spec.
 *
 * Requires: OpenAPI spec URL or file.
 * Maps to OWASP API Top 10.
 */

const API_SPEC_URL =
  process.env.API_SPEC_URL || "http://localhost:3001/api/docs/openapi.json";
const SPEC_FORMAT = process.env.SPEC_FORMAT || "openapi"; // openapi | soap | graphql
const REPORTS_DIR = path.resolve(__dirname, "../../reports");

if (!fs.existsSync(REPORTS_DIR)) {
  fs.mkdirSync(REPORTS_DIR, { recursive: true });
}

const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
const reportName = `api-scan-${timestamp}`;

const dockerCommand = [
  "docker run --rm",
  `--network=host`,
  `-v ${path.resolve(__dirname, "../..")}:/zap/wrk:rw`,
  "-t ghcr.io/zaproxy/zaproxy:stable",
  "zap-api-scan.py",
  `-t ${API_SPEC_URL}`,
  `-f ${SPEC_FORMAT}`,
  `-c configs/api-rules.conf`,
  `-J reports/${reportName}.json`,
  `-r reports/${reportName}.html`,
].join(" ");

console.log(`Running API scan against: ${API_SPEC_URL}`);
console.log(`Format: ${SPEC_FORMAT}`);
console.log(`Report: reports/${reportName}.html\n`);

try {
  execSync(dockerCommand, { stdio: "inherit" });
  console.log("\nAPI scan completed successfully.");
  process.exit(0);
} catch (error) {
  console.log(`\nAPI scan completed with exit code: ${error.status}`);
  process.exit(error.status);
}
