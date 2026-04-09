const express = require("express");
const axios = require("axios");
const zxcvbn = require("zxcvbn");
const https = require("https");
const dns = require("dns").promises;

const router = express.Router();

/*
----------------------------------
1️⃣ Website Security Scanner
----------------------------------
*/

router.post("/scan-website", async (req, res) => {
  try {
    const { url } = req.body;

    if (!url || typeof url !== "string") {
      return res.status(400).json({
        error: "Valid URL is required"
      });
    }

    let formattedUrl = url;

    if (!url.startsWith("http")) {
      formattedUrl = "https://" + url;
    }

    // SSL Fix
    const agent = new https.Agent({
      rejectUnauthorized: false
    });

    // Measure response time
    const startTime = Date.now();

    const response = await axios.get(formattedUrl, {
      httpsAgent: agent
    });

    const endTime = Date.now();

    const headers = response.headers;

    // Header checks
    const headerChecks = {
      "Content-Security-Policy":
        !!headers["content-security-policy"],

      "X-Frame-Options":
        !!headers["x-frame-options"],

      "Strict-Transport-Security":
        !!headers["strict-transport-security"],

      "X-Content-Type-Options":
        !!headers["x-content-type-options"]
    };

    // Find missing headers
    const missingHeaders = Object.keys(headerChecks)
      .filter(header => !headerChecks[header]);

    // Calculate score
    let score = 0;

    if (formattedUrl.startsWith("https")) {
      score += 30;
    }

    Object.values(headerChecks).forEach(value => {
      if (value) score += 15;
    });

    // Determine risk level
    let riskLevel = "High";

    if (score >= 75) riskLevel = "Low";
    else if (score >= 50) riskLevel = "Medium";

    // Final response
    const result = {
      url: formattedUrl,

      securityScore: score,

      riskLevel: riskLevel,

      https: formattedUrl.startsWith("https"),

      responseTime: `${endTime - startTime} ms`,

      headers: headerChecks,

      missingHeaders: missingHeaders,

      summary: {
        totalHeadersChecked: 4,
        headersPresent:
          4 - missingHeaders.length,
        headersMissing:
          missingHeaders.length
      }
    };

    res.json(result);

  } catch (error) {
    res.status(500).json({
      error: "Failed to scan website",
      details: error.message
    });
  }
});

/*
----------------------------------
2️⃣ Injection Detection (Improved)
----------------------------------
*/

router.post("/check-injection", (req, res) => {
  const { input } = req.body;

  if (!input || typeof input !== "string") {
    return res.status(400).json({
      error: "Valid input string required"
    });
  }

  const sqlPatterns = [
    "' OR 1=1",
    "' OR '1'='1",
    "UNION SELECT",
    "DROP TABLE",
    "INSERT INTO",
    "DELETE FROM",
    "UPDATE SET",
    "SELECT * FROM",
    "xp_cmdshell",
    "EXEC",
    "--",
    ";--",
    "'--",
    " OR 1=1#"
  ];

  const xssPatterns = [
    "<script>",
    "</script>",
    "javascript:",
    "onerror=",
    "onload=",
    "<img",
    "<iframe",
    "<svg",
    "<body",
    "alert(",
    "document.cookie",
    "window.location"
  ];

  const lowerInput = input.toLowerCase();

  const sqlRisk = sqlPatterns.some(pattern =>
    lowerInput.includes(pattern.toLowerCase())
  );

  const xssRisk = xssPatterns.some(pattern =>
    lowerInput.includes(pattern.toLowerCase())
  );

  // Risk Level Logic
  let riskLevel = "Safe";

  if (sqlRisk && xssRisk) {
    riskLevel = "Critical";
  } 
  else if (sqlRisk || xssRisk) {
    riskLevel = "High";
  }
let detectedPatterns = [];

sqlPatterns.forEach(pattern => {
  if (lowerInput.includes(pattern.toLowerCase())) {
    detectedPatterns.push(pattern);
  }
});

xssPatterns.forEach(pattern => {
  if (lowerInput.includes(pattern.toLowerCase())) {
    detectedPatterns.push(pattern);
  }
});

res.json({
  sqlInjection: sqlRisk,
  xssInjection: xssRisk,
  riskLevel: riskLevel,
  detectedPatterns: detectedPatterns
});
});

/*
----------------------------------
3️⃣ Password Strength Checker
----------------------------------
*/

router.post("/check-password", (req, res) => {
  const { password } = req.body;

  if (!password || typeof password !== "string") {
    return res.status(400).json({
      error: "Password is required"
    });
  }

  // Run zxcvbn analysis
  const result = zxcvbn(password);

  // Strength Labels
  const strengthLevels = [
    "Very Weak",
    "Weak",
    "Medium",
    "Strong",
    "Very Strong"
  ];

  // Risk Levels
  const riskLevels = [
    "Critical",
    "High",
    "Medium",
    "Low",
    "Safe"
  ];

  /*
  ----------------------------------
  Extra Security Checks
  ----------------------------------
  */

  // Common weak passwords list
  const commonPasswords = [
    "password",
    "123456",
    "123456789",
    "admin",
    "admin123",
    "qwerty",
    "letmein",
    "welcome"
  ];

  // SQL Injection patterns
  const sqlPatterns = [
    "' OR 1=1",
    "UNION SELECT",
    "DROP TABLE",
    "--"
  ];

  // XSS patterns
  const xssPatterns = [
    "<script>",
    "javascript:",
    "onerror=",
    "<img",
    "<svg"
  ];

  const lowerPassword = password.toLowerCase();

  // Check common password
  const isCommon = commonPasswords.includes(lowerPassword);

  // Check SQL patterns
  const containsSQL = sqlPatterns.some(pattern =>
    lowerPassword.includes(pattern.toLowerCase())
  );

  // Check XSS patterns
  const containsXSS = xssPatterns.some(pattern =>
    lowerPassword.includes(pattern.toLowerCase())
  );

  /*
  ----------------------------------
  Build Suggestions
  ----------------------------------
  */

  let extraWarnings = [];

  if (password.length < 8) {
    extraWarnings.push("Password should be at least 8 characters long");
  }

  if (isCommon) {
    extraWarnings.push("Password is too common and easily guessable");
  }

  if (containsSQL) {
    extraWarnings.push("Password contains SQL injection pattern");
  }

  if (containsXSS) {
    extraWarnings.push("Password contains possible XSS pattern");
  }

  /*
  ----------------------------------
  Final Response
  ----------------------------------
  */

  res.json({
    score: result.score,
    strength: strengthLevels[result.score],
    riskLevel: riskLevels[result.score],

    crackTime:
      result.crack_times_display
        .offline_fast_hashing_1e10_per_second,

    suggestions: [
      ...result.feedback.suggestions,
      ...extraWarnings
    ],

    warning: result.feedback.warning,

    flags: {
      commonPassword: isCommon,
      sqlPatternDetected: containsSQL,
      xssPatternDetected: containsXSS
    }
  });
});
/*
----------------------------------
4️⃣ Email Security Scanner
----------------------------------
*/

/*
----------------------------------
4️⃣ Email Security Scanner
----------------------------------
*/

router.post("/scan-email", async (req, res) => {
  try {
    const { email } = req.body;

    if (!email || typeof email !== "string") {
      return res.status(400).json({
        error: "Valid email required"
      });
    }

    // Extract domain
    const domain = email.split("@")[1];

    if (!domain) {
      return res.status(400).json({
        error: "Invalid email format"
      });
    }

    // Get TXT records
    let records;

    try {
      records = await dns.resolveTxt(domain);
    } catch (err) {
      records = [];
    }

    const txtRecords = records.flat().join(" ");

    // Detect protections
    const hasSPF = txtRecords.includes("v=spf1");

    const hasDMARC = txtRecords.includes("v=DMARC1");

    // DKIM check
    let hasDKIM = false;

    try {
      await dns.resolveTxt(
        `default._domainkey.${domain}`
      );
      hasDKIM = true;
    } catch (err) {
      hasDKIM = false;
    }

    /*
    ----------------------------------
    Suggestions Logic
    ----------------------------------
    */

    let suggestions = [];

    if (!hasSPF) {
      suggestions.push(
        "Add SPF record to authorize sending mail servers"
      );
    }

    if (!hasDKIM) {
      suggestions.push(
        "Enable DKIM to digitally sign outgoing emails"
      );
    }

    if (!hasDMARC) {
      suggestions.push(
        "Add DMARC policy to protect against email spoofing"
      );
    }

    /*
    ----------------------------------
    Risk Logic
    ----------------------------------
    */

    let emailRisk = "High";

    if (
      hasSPF ||
      hasDKIM ||
      hasDMARC
    ) {
      emailRisk = "Medium";
    }

    if (
      hasSPF &&
      hasDKIM &&
      hasDMARC
    ) {
      emailRisk = "Low";
    }

    /*
    ----------------------------------
    Final Response
    ----------------------------------
    */

    res.json({
      domain: domain,

      SPF: hasSPF,
      DKIM: hasDKIM,
      DMARC: hasDMARC,

      riskLevel: emailRisk,

      suggestions: suggestions
    });

  } catch (error) {
    res.status(500).json({
      error: "Failed to scan email",
      details: error.message
    });
  }
});
module.exports = router;