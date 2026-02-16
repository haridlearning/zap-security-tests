const ZapClient = require("zap-api-nodejs");

/**
 * Authenticated Scan — uses ZAP API to perform scans with authentication.
 *
 * Flow:
 *   1. Start ZAP daemon (Docker or local)
 *   2. Configure authentication context
 *   3. Spider authenticated pages
 *   4. Run active scan
 *   5. Generate report
 */

const TARGET_URL = process.env.TARGET_URL || "http://localhost:3000";
const ZAP_API_URL = process.env.ZAP_API_URL || "http://localhost:8080";
const ZAP_API_KEY = process.env.ZAP_API_KEY || "";
const LOGIN_URL = `${TARGET_URL}/api/auth/login`;
const USERNAME = process.env.TEST_USERNAME || "testuser";
const PASSWORD = process.env.TEST_PASSWORD || "testpass";

const zaproxy = new ZapClient({
  apiKey: ZAP_API_KEY,
  proxy: ZAP_API_URL,
});

async function runAuthenticatedScan() {
  console.log(`Starting authenticated scan against: ${TARGET_URL}\n`);

  try {
    // 1. Create a new context
    const contextId = await zaproxy.context
      .newContext("auth-context")
      .then((res) => res.contextId);
    console.log(`Created context: ${contextId}`);

    // 2. Include target in context
    await zaproxy.context.includeInContext(
      "auth-context",
      `${TARGET_URL}.*`
    );

    // 3. Set authentication method (JSON-based login)
    await zaproxy.authentication.setAuthenticationMethod(
      contextId,
      "jsonBasedAuthentication",
      `loginUrl=${encodeURIComponent(LOGIN_URL)}&` +
        `loginRequestData=${encodeURIComponent(
          JSON.stringify({ username: "{%username%}", password: "{%password%}" })
        )}`
    );

    // 4. Set login indicator (regex to detect logged-in state)
    await zaproxy.authentication.setLoggedInIndicator(
      contextId,
      "\\Q/dashboard\\E|\\Qlogout\\E"
    );

    await zaproxy.authentication.setLoggedOutIndicator(
      contextId,
      "\\Qlogin\\E|\\QSign In\\E"
    );

    // 5. Create user
    const userId = await zaproxy.users
      .newUser(contextId, "test-user")
      .then((res) => res.userId);

    await zaproxy.users.setAuthenticationCredentials(
      contextId,
      userId,
      `username=${USERNAME}&password=${PASSWORD}`
    );

    await zaproxy.users.setUserEnabled(contextId, userId, true);
    await zaproxy.forcedUser.setForcedUser(contextId, userId);
    await zaproxy.forcedUser.setForcedUserModeEnabled(true);

    console.log("Authentication configured. Starting spider...\n");

    // 6. Spider (crawl) the application
    const spiderScanId = await zaproxy.spider
      .scan(TARGET_URL, undefined, undefined, contextId)
      .then((res) => res.scan);

    await waitForScan(zaproxy.spider, spiderScanId, "Spider");

    // 7. Active scan
    console.log("\nStarting active scan...\n");
    const activeScanId = await zaproxy.ascan
      .scan(TARGET_URL, undefined, undefined, undefined, undefined, contextId)
      .then((res) => res.scan);

    await waitForScan(zaproxy.ascan, activeScanId, "Active Scan");

    // 8. Get alerts
    const alerts = await zaproxy.core.alerts(TARGET_URL, 0, 100);
    console.log(`\nFound ${alerts.alerts.length} alerts:`);

    const alertsByRisk = groupAlertsByRisk(alerts.alerts);
    printAlertSummary(alertsByRisk);

    // 9. Generate report
    const report = await zaproxy.reports.generate(
      "Authenticated Security Scan",
      "traditional-html",
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      "/zap/wrk/reports/auth-scan-report.html"
    );
    console.log("\nReport generated: reports/auth-scan-report.html");

    // Exit with appropriate code
    const hasHighAlerts = alertsByRisk.High > 0 || alertsByRisk.Critical > 0;
    process.exit(hasHighAlerts ? 2 : 0);
  } catch (error) {
    console.error("Scan failed:", error.message);
    process.exit(1);
  }
}

async function waitForScan(scanApi, scanId, label) {
  let progress = 0;
  while (progress < 100) {
    const status = await scanApi.status(scanId);
    progress = parseInt(status.status, 10);
    process.stdout.write(`\r${label} progress: ${progress}%`);
    if (progress < 100) {
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
  }
  console.log(`\n${label} complete.`);
}

function groupAlertsByRisk(alerts) {
  const grouped = { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 };
  alerts.forEach((alert) => {
    const risk = alert.risk || "Informational";
    grouped[risk] = (grouped[risk] || 0) + 1;
  });
  return grouped;
}

function printAlertSummary(grouped) {
  console.log("\n--- Alert Summary ---");
  Object.entries(grouped).forEach(([risk, count]) => {
    if (count > 0) {
      console.log(`  ${risk}: ${count}`);
    }
  });
}

runAuthenticatedScan();
