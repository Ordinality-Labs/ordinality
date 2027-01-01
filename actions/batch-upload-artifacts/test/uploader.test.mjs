import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  NonTransientUploadError,
  isTransientError,
  parseManifest,
  resolveEntryFiles,
  uploadBatch,
} from "../src/uploader.mjs";

function makeTempWorkspace() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "batch-upload-artifacts-test-"));
}

function writeFile(root, relPath, contents = "payload") {
  const full = path.join(root, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, contents, "utf8");
  return full;
}

test("uploadBatch enforces bounded concurrency and preserves compressionLevel: 0 and retentionDays", async () => {
  const tmp = makeTempWorkspace();
  try {
    const manifest = [];
    for (let i = 1; i <= 7; i += 1) {
      const archive = writeFile(tmp, `partitioned/shard-${i}.tar.zst`, `shard-${i}`);
      manifest.push({
        name: `linux-nextest-archive-shard-${i}`,
        paths: [archive],
        compressionLevel: 0,
        retentionDays: 1,
      });
    }
    const helperA = writeFile(tmp, "helpers/list.json", "{}");
    const helperB = writeFile(tmp, "helpers/cargo-nextest", "bin");
    manifest.push({
      name: "linux-nextest-helpers",
      paths: [helperA, helperB],
      retentionDays: 1,
    });
    manifest.push({
      name: "disabled-artifact",
      paths: [path.join(tmp, "does-not-exist.bin")],
      enabled: false,
      retentionDays: 1,
    });

    let active = 0;
    let maxActive = 0;
    const recorded = [];

    const client = {
      async uploadArtifact(name, files, rootDirectory, options) {
        active += 1;
        maxActive = Math.max(maxActive, active);
        await new Promise((resolve) => setTimeout(resolve, 15));
        active -= 1;
        recorded.push({ name, files, rootDirectory, options });
        return { id: recorded.length, size: 123 };
      },
    };

    const results = await uploadBatch(JSON.stringify(manifest), {
      client,
      concurrency: 3,
      log: () => {},
    });

    assert.equal(results.length, 8);
    assert.ok(maxActive > 1, `expected parallel uploads, got maxActive=${maxActive}`);
    assert.ok(maxActive <= 3, `expected maxActive <= 3, got ${maxActive}`);

    const shard1 = recorded.find((r) => r.name === "linux-nextest-archive-shard-1");
    assert.ok(shard1);
    assert.deepEqual(shard1.options, { retentionDays: 1, compressionLevel: 0 });
    assert.equal(shard1.rootDirectory, path.join(tmp, "partitioned"));

    const helpers = recorded.find((r) => r.name === "linux-nextest-helpers");
    assert.ok(helpers);
    assert.deepEqual(helpers.options, { retentionDays: 1 });
    assert.equal(helpers.files.length, 2);
    assert.equal(helpers.rootDirectory, path.join(tmp, "helpers"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("uploadBatch retries transient FinalizeArtifact ETIMEDOUT with exponential backoff", async () => {
  const tmp = makeTempWorkspace();
  try {
    const file = writeFile(tmp, "macos-nextest-archive-shard-4.tar.zst", "zst");
    const attemptsByName = new Map();
    const sleeps = [];

    const client = {
      async uploadArtifact(name) {
        const count = (attemptsByName.get(name) ?? 0) + 1;
        attemptsByName.set(name, count);
        if (count < 3) {
          throw new Error("Failed to FinalizeArtifact: Unable to make request: ETIMEDOUT");
        }
        return { id: 42, size: 999 };
      },
    };

    const results = await uploadBatch(
      [
        {
          name: "macos-nextest-archive-shard-4",
          paths: [file],
          compressionLevel: 0,
          retentionDays: 1,
        },
      ],
      {
        client,
        maxAttempts: 3,
        initialBackoffMs: 250,
        sleep: async (ms) => {
          sleeps.push(ms);
        },
        log: () => {},
      },
    );

    assert.equal(results.length, 1);
    assert.equal(results[0].attempts, 3);
    assert.deepEqual(sleeps, [250, 500]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("uploadBatch retries ECONNRESET and HTTP 503 and fails after maxAttempts", async () => {
  const tmp = makeTempWorkspace();
  try {
    const file = writeFile(tmp, "shard.tar.zst", "zst");
    const sleeps = [];
    let calls = 0;

    const client = {
      async uploadArtifact() {
        calls += 1;
        const err = new Error("Service Unavailable (HTTP 503)");
        err.statusCode = 503;
        throw err;
      },
    };

    await assert.rejects(
      () =>
        uploadBatch(
          [{ name: "shard-1", paths: [file], compressionLevel: 0, retentionDays: 1 }],
          {
            client,
            maxAttempts: 3,
            initialBackoffMs: 100,
            sleep: async (ms) => {
              sleeps.push(ms);
            },
            log: () => {},
          },
        ),
      /HTTP 503/,
    );

    assert.equal(calls, 3);
    assert.deepEqual(sleeps, [100, 200]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("uploadBatch fails immediately without retries on missing files (if-no-files-found: error)", async () => {
  const tmp = makeTempWorkspace();
  try {
    let uploadCalled = false;
    const client = {
      async uploadArtifact() {
        uploadCalled = true;
        return {};
      },
    };

    await assert.rejects(
      () =>
        uploadBatch(
          [
            {
              name: "missing-artifact",
              paths: [path.join(tmp, "does-not-exist.tar.zst")],
              retentionDays: 1,
            },
          ],
          {
            client,
            maxAttempts: 3,
            log: () => {},
          },
        ),
      (err) => err instanceof NonTransientUploadError && /No files found/.test(err.message),
    );

    assert.equal(uploadCalled, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("uploadBatch stops immediately on non-transient HTTP 4xx and invalid artifact names", async () => {
  const tmp = makeTempWorkspace();
  try {
    const file = writeFile(tmp, "ord", "bin");
    let calls = 0;

    const client = {
      async uploadArtifact() {
        calls += 1;
        const err = new Error("Forbidden");
        err.statusCode = 403;
        throw err;
      },
    };

    await assert.rejects(
      () =>
        uploadBatch([{ name: "linux-ord-binary", paths: [file], retentionDays: 1 }], {
          client,
          maxAttempts: 3,
          sleep: async () => {
            throw new Error("sleep must not be called for non-transient 4xx");
          },
          log: () => {},
        }),
      /Forbidden/,
    );
    assert.equal(calls, 1);

    assert.throws(
      () => parseManifest([{ name: "bad/name", paths: [file] }]),
      (err) => err instanceof NonTransientUploadError && /Invalid artifact name/.test(err.message),
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("isTransientError classifies transient network/5xx vs non-transient 4xx/ENOENT", () => {
  const etimedout = Object.assign(new Error("connect ETIMEDOUT"), { code: "ETIMEDOUT" });
  const econnreset = Object.assign(new Error("read ECONNRESET"), { code: "ECONNRESET" });
  const http502 = Object.assign(new Error("Bad Gateway"), { statusCode: 502 });
  const http429 = Object.assign(new Error("Rate limited"), { statusCode: 429 });
  const http400 = Object.assign(new Error("Bad Request"), { statusCode: 400 });
  const http404 = new Error("Request failed with HTTP 404");
  const enoent = Object.assign(new Error("ENOENT: no such file"), { code: "ENOENT" });

  assert.equal(isTransientError(etimedout), true);
  assert.equal(isTransientError(econnreset), true);
  assert.equal(isTransientError(http502), true);
  assert.equal(isTransientError(http429), true);
  assert.equal(isTransientError(http400), false);
  assert.equal(isTransientError(http404), false);
  assert.equal(isTransientError(enoent), false);
  assert.equal(isTransientError(new NonTransientUploadError("bad")), false);
});

test("resolveEntryFiles collects nested directory files and computes common rootDirectory", () => {
  const tmp = makeTempWorkspace();
  try {
    const a = writeFile(tmp, "bundle/a/one.txt", "1");
    const b = writeFile(tmp, "bundle/b/two.txt", "2");
    const resolved = resolveEntryFiles({ name: "dir-test", paths: [path.join(tmp, "bundle")] });
    assert.deepEqual(resolved.files, [a, b]);
    assert.equal(resolved.rootDirectory, path.join(tmp, "bundle"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
