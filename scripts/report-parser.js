const fs = require("fs");
const path = require("path");

/**
 * Report Parser — reads ZAP JSON reports and outputs a summary.
 * Used by CI to determine pass/fail and generate PR comments.
 */

const REPORTS_DIR = path.resolve(__dirname, "../reports");
const SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"];

function parseReport(reportPath) {
  const raw = fs.readFileSync(reportPath, "utf8");
  const report = JSON.parse(raw);
  return report;
}

function summarizeAlerts(report) {
  const alerts = report.site?.[0]?.alerts || report.alerts || [];

  const summary = {
    total: alerts.length,
    byRisk: {},
    failingAlerts: [],
  };

  alerts.forEach((alert) => {
    const risk = alert.riskdesc?.split(" ")[0] || alert.risk || "Informational";
    if (!summary.byRisk[risk]) {
      summary.byRisk[risk] = [];
    }
    summary.byRisk[risk].push({
      name: alert.alert || alert.name,
      description: alert.desc || alert.description,
      solution: alert.solution,
      count: alert.instances?.length || alert.count || 1,
      cweId: alert.cweid,
      wascId: alert.wascid,
    });

    // High and Critical are failures
    if (risk === "High" || risk === "Critical") {
      summary.failingAlerts.push(alert.alert || alert.name);
    }
  });

  return summary;
}

function printSummary(summary) {
  console.log("=== ZAP Security Scan Summary ===\n");
  console.log(`Total alerts: ${summary.total}\n`);

  SEVERITY_ORDER.forEach((severity) => {
    const alerts = summary.byRisk[severity];
    if (alerts && alerts.length > 0) {
      console.log(`${severity} (${alerts.length}):`);
      alerts.forEach((alert) => {
        console.log(`  - ${alert.name} (${alert.count} instance(s))`);
        if (alert.cweId) {
          console.log(`    CWE-${alert.cweId}`);
        }
      });
      console.log();
    }
  });

  if (summary.failingAlerts.length > 0) {
    console.log("FAILED — The following High/Critical alerts require fixing:");
    summary.failingAlerts.forEach((a) => console.log(`  - ${a}`));
    return false;
  }

  console.log("PASSED — No High or Critical alerts found.");
  return true;
}

// Find the most recent JSON report
const jsonFiles = fs
  .readdirSync(REPORTS_DIR)
  .filter((f) => f.endsWith(".json"))
  .map((f) => ({
    name: f,
    path: path.join(REPORTS_DIR, f),
    mtime: fs.statSync(path.join(REPORTS_DIR, f)).mtime,
  }))
  .sort((a, b) => b.mtime - a.mtime);

if (jsonFiles.length === 0) {
  console.error("No JSON reports found in reports/ directory.");
  process.exit(1);
}

const reportPath = jsonFiles[0].path;
console.log(`Parsing report: ${jsonFiles[0].name}\n`);

const report = parseReport(reportPath);
const summary = summarizeAlerts(report);
const passed = printSummary(summary);

// Write summary JSON for CI consumption
fs.writeFileSync(
  path.join(REPORTS_DIR, "summary.json"),
  JSON.stringify(summary, null, 2)
);

process.exit(passed ? 0 : 2);
