import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const stackEntryPath = path.resolve(__dirname, "..", "bin", "index.js");

const SAMPLE_WIF_POOL =
    "projects/123456789012/locations/global/workloadIdentityPools/github-actions";

function resolveOutput(output) {
    return new Promise((resolve) => {
        output.apply((value) => {
            resolve(value);
            return value;
        });
    });
}

async function loadStackWithConfig(configMap) {
    const pulumi = require("@pulumi/pulumi");
    const createdResources = [];

    process.env.PULUMI_CONFIG = JSON.stringify(configMap);
    pulumi.runtime.setAllConfig(configMap);
    pulumi.runtime.setMocks(
        {
            newResource(args) {
                const state = { ...args.inputs };
                if (args.type === "gcp:serviceaccount/account:Account") {
                    const accountId = args.inputs.accountId;
                    const project = args.inputs.project;
                    state.email = `${accountId}@${project}.iam.gserviceaccount.com`;
                    state.name = `projects/${project}/serviceAccounts/${state.email}`;
                } else if (args.type === "gcp:spanner/instance:Instance") {
                    state.state = "READY";
                }
                createdResources.push({
                    type: args.type,
                    name: args.name,
                    inputs: args.inputs,
                    state,
                });
                return {
                    id: `${args.name}_id`,
                    state,
                };
            },
            call(args) {
                return args.inputs;
            },
        },
        "ordinality-infra",
        "dev",
        true,
    );

    delete require.cache[stackEntryPath];
    const exportsObj = require(stackEntryPath);
    // Allow async resource registrations to flush.
    await new Promise((resolve) => setTimeout(resolve, 50));
    return { exportsObj, createdResources };
}

test("fails with clear error when wifPoolName is missing", async () => {
    await assert.rejects(
        () =>
            loadStackWithConfig({
                "gcp:project": "ordinality-spannercg",
            }),
        /Missing required Pulumi config `wifPoolName`/,
    );
});

test("fails with clear error when wifPoolName is malformed", async () => {
    await assert.rejects(
        () =>
            loadStackWithConfig({
                "gcp:project": "ordinality-spannercg",
                "ordinality-infra:wifPoolName": "github-actions",
            }),
        /Invalid Pulumi config `wifPoolName`/,
    );
});

test("fails with clear error when stitchApiUrl uses a placeholder or non-https host", async () => {
    for (const badUrl of [
        "http://stitch.ordinality.dev/v1/snapshots",
        "https://stitch.example/v1/snapshots",
        "https://example.com/v1/snapshots",
        "https://localhost/v1/snapshots",
        "not-a-url",
    ]) {
        await assert.rejects(
            () =>
                loadStackWithConfig({
                    "gcp:project": "ordinality-spannercg",
                    "ordinality-infra:wifPoolName": SAMPLE_WIF_POOL,
                    "ordinality-infra:stitchApiUrl": badUrl,
                }),
            /Invalid Pulumi config `stitchApiUrl`/,
        );
    }
});

test("provisions WIF IAM binding and both GitHub Actions variables when configured", async () => {
    const { exportsObj, createdResources } = await loadStackWithConfig({
        "gcp:project": "ordinality-spannercg",
        "ordinality-infra:wifPoolName": SAMPLE_WIF_POOL,
        "ordinality-infra:stitchApiUrl": "https://stitch.ordinality.dev/v1/snapshots",
    });

    const saEmail = await resolveOutput(exportsObj.outSpannercgIndexServiceAccountEmail);
    assert.equal(saEmail, "spannercg-index-writer@ordinality-spannercg.iam.gserviceaccount.com");
    assert.equal(exportsObj.outGithubRepository, "Ordinality-Labs/ordinality");
    assert.equal(exportsObj.outStitchApiUrlConfigured, true);

    const wifBinding = createdResources.find(
        (r) => r.type === "gcp:serviceaccount/iAMMember:IAMMember" && r.name === "spannercg-index-writer-wif-main",
    );
    assert.ok(wifBinding, "expected WIF IAMMember binding");
    assert.equal(wifBinding.inputs.role, "roles/iam.workloadIdentityUser");
    assert.equal(
        wifBinding.inputs.member,
        `principal://iam.googleapis.com/${SAMPLE_WIF_POOL}/subject/repo:Ordinality-Labs/ordinality:ref:refs/heads/main`,
    );

    const githubVars = createdResources.filter(
        (r) => r.type === "github:index/actionsVariable:ActionsVariable",
    );
    assert.equal(githubVars.length, 2);

    const indexSaVar = githubVars.find((r) => r.inputs.variableName === "GCP_WIF_INDEX_SERVICE_ACCOUNT");
    assert.ok(indexSaVar, "expected GCP_WIF_INDEX_SERVICE_ACCOUNT ActionsVariable");
    assert.equal(indexSaVar.inputs.repository, "ordinality");
    assert.equal(indexSaVar.inputs.value, saEmail);

    const stitchUrlVar = githubVars.find((r) => r.inputs.variableName === "STITCH_API_URL");
    assert.ok(stitchUrlVar, "expected STITCH_API_URL ActionsVariable");
    assert.equal(stitchUrlVar.inputs.repository, "ordinality");
    assert.equal(stitchUrlVar.inputs.value, "https://stitch.ordinality.dev/v1/snapshots");
});

test("manages GCP_WIF_INDEX_SERVICE_ACCOUNT even when optional stitchApiUrl is omitted", async () => {
    const { exportsObj, createdResources } = await loadStackWithConfig({
        "gcp:project": "ordinality-spannercg",
        "ordinality-infra:wifPoolName": SAMPLE_WIF_POOL,
    });

    assert.equal(exportsObj.outStitchApiUrlConfigured, false);
    const githubVars = createdResources.filter(
        (r) => r.type === "github:index/actionsVariable:ActionsVariable",
    );
    assert.equal(githubVars.length, 1);
    assert.equal(githubVars[0].inputs.variableName, "GCP_WIF_INDEX_SERVICE_ACCOUNT");
});
