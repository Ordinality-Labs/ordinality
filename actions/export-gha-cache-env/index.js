"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");

const VARS = [
  { name: "ACTIONS_CACHE_URL", secret: false },
  { name: "ACTIONS_RESULTS_URL", secret: false },
  { name: "ACTIONS_CACHE_SERVICE_V2", secret: false },
  { name: "ACTIONS_RUNTIME_TOKEN", secret: true },
];

function appendGitHubEnv(envPath, name, value) {
  if (!value.includes("\n") && !value.includes("\r")) {
    fs.appendFileSync(envPath, `${name}=${value}${os.EOL}`, "utf8");
    return;
  }
  const delimiter = `ghadelim_${crypto.randomBytes(12).toString("hex")}`;
  fs.appendFileSync(
    envPath,
    `${name}<<${delimiter}${os.EOL}${value}${os.EOL}${delimiter}${os.EOL}`,
    "utf8",
  );
}

function main() {
  const envPath = process.env.GITHUB_ENV;
  if (!envPath) {
    return;
  }

  let exported = 0;
  for (const { name, secret } of VARS) {
    const value = process.env[name];
    if (!value) {
      continue;
    }
    if (secret) {
      process.stdout.write(`::add-mask::${value}${os.EOL}`);
    }
    appendGitHubEnv(envPath, name, value);
    exported += 1;
  }

  process.stdout.write(
    `export-gha-cache-env: exported ${exported} cache runtime variable(s).${os.EOL}`,
  );
}

main();
