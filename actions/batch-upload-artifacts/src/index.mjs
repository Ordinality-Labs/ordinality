import fs from "node:fs";
import { DefaultArtifactClient } from "@actions/artifact";
import {
  DEFAULT_CONCURRENCY,
  DEFAULT_INITIAL_BACKOFF_MS,
  DEFAULT_MAX_ATTEMPTS,
  uploadBatch,
} from "./uploader.mjs";

function getInput(name) {
  const envKey = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  return (process.env[envKey] ?? "").trim();
}

function parseIntInput(name, fallback) {
  const raw = getInput(name);
  if (!raw) {
    return fallback;
  }
  if (!/^\d+$/.test(raw)) {
    throw new Error(`Invalid integer input '${name}': '${raw}'`);
  }
  return Number.parseInt(raw, 10);
}

async function main() {
  const manifestRaw = getInput("manifest");
  const manifestFile = getInput("manifest-file");

  if (!manifestRaw && !manifestFile) {
    throw new Error("Either 'manifest' or 'manifest-file' input must be provided.");
  }
  if (manifestRaw && manifestFile) {
    throw new Error("Provide only one of 'manifest' or 'manifest-file', not both.");
  }

  const rawContent = manifestFile ? fs.readFileSync(manifestFile, "utf8") : manifestRaw;
  const concurrency = parseIntInput("concurrency", DEFAULT_CONCURRENCY);
  const maxAttempts = parseIntInput("max-attempts", DEFAULT_MAX_ATTEMPTS);
  const initialBackoffMs = parseIntInput("initial-backoff-ms", DEFAULT_INITIAL_BACKOFF_MS);

  const client = new DefaultArtifactClient();
  await uploadBatch(rawContent, {
    client,
    concurrency,
    maxAttempts,
    initialBackoffMs,
  });
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`::error::batch-upload-artifacts failed: ${message}\n`);
  process.exitCode = 1;
});
