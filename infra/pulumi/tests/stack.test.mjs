import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const stackEntryPath = path.resolve(__dirname, "..", "bin", "index.js");
const devStackConfigPath = path.resolve(__dirname, "..", "Pulumi.dev.yaml");

const SAMPLE_WIF_POOL =
    "projects/123456789012/locations/global/workloadIdentityPools/github-actions";
const SAMPLE_STITCH_API_URL = "https://stitch.ordinality.dev/v1/snapshots";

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
                } else if (args.type === "gcp:cloudrunv2/service:Service") {
                    state.uri = `https://${args.inputs.name}-abc123-uc.a.run.app`;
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

test("fails with clear error when wifPoolName is malformed or uses placeholders", async () => {
    for (const badPool of [
        "github-actions",
        "projects/<PROJECT_NUMBER>/locations/global/workloadIdentityPools/<POOL_ID>",
    ]) {
        await assert.rejects(
            () =>
                loadStackWithConfig({
                    "gcp:project": "ordinality-spannercg",
                    "ordinality-infra:wifPoolName": badPool,
                }),
            /Invalid Pulumi config `wifPoolName`/,
        );
    }
});

test("provisions WIF index writer and GCP_WIF_INDEX_SERVICE_ACCOUNT without STITCH_API_URL when stitchApiUrl is unset or blank", async () => {
    for (const configMap of [
        {
            "gcp:project": "ordinality-spannercg",
            "ordinality-infra:wifPoolName": SAMPLE_WIF_POOL,
        },
        {
            "gcp:project": "ordinality-spannercg",
            "ordinality-infra:wifPoolName": SAMPLE_WIF_POOL,
            "ordinality-infra:stitchApiUrl": "   ",
        },
    ]) {
        const { exportsObj, createdResources } = await loadStackWithConfig(configMap);

        const saEmail = await resolveOutput(exportsObj.outSpannercgIndexServiceAccountEmail);
        assert.equal(saEmail, "spannercg-index-writer@ordinality-spannercg.iam.gserviceaccount.com");
        assert.equal(exportsObj.outStitchApiUrlConfigured, false);
        assert.equal(exportsObj.outManageBillingService, false);

        const wifBinding = createdResources.find(
            (r) => r.type === "gcp:serviceaccount/iAMMember:IAMMember" && r.name === "spannercg-index-writer-wif-main",
        );
        assert.ok(wifBinding, "expected WIF IAMMember binding when stitchApiUrl is unset");

        const githubVars = createdResources.filter(
            (r) => r.type === "github:index/actionsVariable:ActionsVariable",
        );
        assert.equal(githubVars.length, 1);
        assert.equal(githubVars[0].inputs.variableName, "GCP_WIF_INDEX_SERVICE_ACCOUNT");
        assert.equal(githubVars[0].inputs.value, saEmail);
        assert.equal(
            githubVars.find((r) => r.inputs.variableName === "STITCH_API_URL"),
            undefined,
        );
    }
});

test("fails with clear error when stitchApiUrl uses a placeholder, credentials, or non-https host", async () => {
    for (const badUrl of [
        "http://stitch.ordinality.dev/v1/snapshots",
        "https://stitch.example/v1/snapshots",
        "https://example.com/v1/snapshots",
        "https://localhost/v1/snapshots",
        "https://<YOUR_STITCH_INGESTION_HOST>/v1/snapshots",
        "https://user:pass@stitch.ordinality.dev/v1/snapshots",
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

    // Verify billing resources are isolated and not registered when manageBillingService defaults to false.
    assert.equal(exportsObj.outManageBillingService, false);
    assert.equal(exportsObj.outBillingServiceName, undefined);
    assert.equal(exportsObj.outBillingServiceUrl, undefined);
    assert.equal(exportsObj.outBillingServiceAccountEmail, undefined);
    assert.equal(exportsObj.outBillingStateBucket, undefined);
    assert.equal(exportsObj.outBillingDomain, undefined);
    assert.equal(exportsObj.outBillingDnsTarget, undefined);
    assert.equal(exportsObj.outBillingArtifactRegistry, undefined);
    const billingResourceTypes = new Set([
        "gcp:cloudrunv2/service:Service",
        "gcp:cloudrunv2/serviceIamMember:ServiceIamMember",
        "gcp:cloudrun/domainMapping:DomainMapping",
        "gcp:artifactregistry/repository:Repository",
        "gcp:storage/bucket:Bucket",
        "gcp:storage/bucketIAMMember:BucketIAMMember",
        "gcp:secretmanager/secret:Secret",
        "gcp:secretmanager/secretIamMember:SecretIamMember",
        "gcp:dns/recordSet:RecordSet",
    ]);
    assert.deepEqual(
        createdResources.filter(
            (r) =>
                billingResourceTypes.has(r.type) ||
                r.name.includes("pqvcs-billing") ||
                (r.type === "gcp:projects/service:Service" &&
                    [
                        "run.googleapis.com",
                        "secretmanager.googleapis.com",
                        "artifactregistry.googleapis.com",
                        "storage.googleapis.com",
                        "dns.googleapis.com",
                    ].includes(r.inputs.service)),
        ),
        [],
        "expected zero pqvcs-billing-service resources when manageBillingService defaults to false",
    );
});

test("registers zero pqvcs-billing-service resources when manageBillingService is explicitly false even with billing config set", async () => {
    const { exportsObj, createdResources } = await loadStackWithConfig({
        "gcp:project": "ordinality-spannercg",
        "ordinality-infra:wifPoolName": SAMPLE_WIF_POOL,
        "ordinality-infra:stitchApiUrl": SAMPLE_STITCH_API_URL,
        "ordinality-infra:manageBillingService": "false",
        "ordinality-infra:billingDnsZoneName": "ordinality-dev-zone",
        "ordinality-infra:stripeTeamPriceId": "price_team_live_123",
    });

    assert.equal(exportsObj.outManageBillingService, false);
    assert.equal(
        createdResources.filter((r) => r.name.includes("pqvcs-billing")).length,
        0,
    );
    assert.equal(
        createdResources.filter((r) => r.type === "gcp:dns/recordSet:RecordSet").length,
        0,
    );
    const spannerInstance = createdResources.find(
        (r) => r.type === "gcp:spanner/instance:Instance" && r.name === "spannercg-free",
    );
    assert.ok(spannerInstance, "expected protected spannercg-free Spanner instance");
});

test("Pulumi.dev.yaml keeps manageBillingService false, commits live wifPoolName, and keeps secrets out of YAML", () => {
    const devYaml = fs.readFileSync(devStackConfigPath, "utf8");
    assert.match(devYaml, /^\s*ordinality-infra:manageBillingService:\s*"false"\s*$/m);
    assert.match(
        devYaml,
        /^\s*ordinality-infra:wifPoolName:\s*projects\/326379771857\/locations\/global\/workloadIdentityPools\/github-actions\s*$/m,
    );
    assert.match(devYaml, /pulumi config set stitchApiUrl /);
    assert.doesNotMatch(devYaml, /^\s*github:token:/m);
    assert.doesNotMatch(devYaml, /^\s*ordinality-infra:stitchApiKey:/m);
    assert.doesNotMatch(devYaml, /^\s*ordinality-infra:stitchApiUrl:/m);
});

test("provisions pqvcs-billing-service on Cloud Run with Secret Manager mounts, GCS state bucket, and domain mapping when manageBillingService is true", async () => {
    const { exportsObj, createdResources } = await loadStackWithConfig({
        "gcp:project": "ordinality-spannercg",
        "ordinality-infra:wifPoolName": SAMPLE_WIF_POOL,
        "ordinality-infra:stitchApiUrl": SAMPLE_STITCH_API_URL,
        "ordinality-infra:manageBillingService": "true",
        "ordinality-infra:billingDnsZoneName": "ordinality-dev-zone",
        "ordinality-infra:stripeTeamPriceId": "price_team_live_123",
    });

    assert.equal(exportsObj.outManageBillingService, true);
    const billingSaEmail = await resolveOutput(exportsObj.outBillingServiceAccountEmail);
    assert.equal(billingSaEmail, "pqvcs-billing-service@ordinality-spannercg.iam.gserviceaccount.com");
    assert.equal(await resolveOutput(exportsObj.outBillingDomain), "billing.ordinality.dev");
    assert.equal(exportsObj.outBillingDnsTarget, "ghs.googlehosted.com.");
    assert.equal(await resolveOutput(exportsObj.outBillingStateBucket), "ordinality-spannercg-billing-state");

    // Verify all 4 Secret Manager secrets and least-privilege accessor bindings exist.
    const secrets = createdResources.filter((r) => r.type === "gcp:secretmanager/secret:Secret");
    assert.deepEqual(
        secrets.map((r) => r.inputs.secretId).sort(),
        [
            "pqvcs-license-signing-key",
            "pqvcs-portal-token-secret",
            "stripe-secret-key",
            "stripe-webhook-secret",
        ],
    );
    const secretBindings = createdResources.filter(
        (r) => r.type === "gcp:secretmanager/secretIamMember:SecretIamMember",
    );
    assert.equal(secretBindings.length, 4);
    for (const binding of secretBindings) {
        assert.equal(binding.inputs.role, "roles/secretmanager.secretAccessor");
        assert.equal(binding.inputs.member, `serviceAccount:${billingSaEmail}`);
    }

    // Verify GCS state bucket and IAM binding.
    const bucket = createdResources.find(
        (r) => r.type === "gcp:storage/bucket:Bucket" && r.name === "pqvcs-billing-state",
    );
    assert.ok(bucket, "expected pqvcs-billing-state GCS bucket");
    assert.equal(bucket.inputs.uniformBucketLevelAccess, true);
    assert.equal(bucket.inputs.publicAccessPrevention, "enforced");
    assert.equal(bucket.inputs.versioning.enabled, true);

    const bucketIam = createdResources.find(
        (r) => r.type === "gcp:storage/bucketIAMMember:BucketIAMMember",
    );
    assert.ok(bucketIam, "expected GCS bucket IAM binding");
    assert.equal(bucketIam.inputs.role, "roles/storage.objectUser");
    assert.equal(bucketIam.inputs.member, `serviceAccount:${billingSaEmail}`);

    // Verify Cloud Run v2 Service mounts ML-DSA-87 signing key volume and Stripe secrets.
    const cloudRun = createdResources.find(
        (r) => r.type === "gcp:cloudrunv2/service:Service" && r.name === "pqvcs-billing-service",
    );
    assert.ok(cloudRun, "expected pqvcs-billing-service Cloud Run service");
    assert.equal(cloudRun.inputs.template.serviceAccount, billingSaEmail);
    const container = cloudRun.inputs.template.containers[0];
    assert.equal(container.startupProbe.httpGet.path, "/healthz");
    assert.equal(container.livenessProbe.httpGet.path, "/healthz");
    assert.equal(container.volumeMounts[0].mountPath, "/run/secrets/license-signing-key");
    const envByName = Object.fromEntries(container.envs.map((e) => [e.name, e]));
    assert.equal(
        envByName.PQVCS_LICENSE_SIGNING_KEY_FILE.value,
        "/run/secrets/license-signing-key/key.txt",
    );
    assert.equal(envByName.PQVCS_BILLING_GCS_BUCKET.value, "ordinality-spannercg-billing-state");
    assert.equal(envByName.STRIPE_TEAM_PRICE_ID.value, "price_team_live_123");
    assert.equal(envByName.STRIPE_SECRET_KEY.valueSource.secretKeyRef.secret, "stripe-secret-key");
    assert.equal(
        envByName.STRIPE_WEBHOOK_SECRET.valueSource.secretKeyRef.secret,
        "stripe-webhook-secret",
    );
    assert.equal(
        envByName.PQVCS_PORTAL_TOKEN_SECRET.valueSource.secretKeyRef.secret,
        "pqvcs-portal-token-secret",
    );

    // Verify Cloud Run DomainMapping and Cloud DNS CNAME record.
    const domainMapping = createdResources.find(
        (r) => r.type === "gcp:cloudrun/domainMapping:DomainMapping",
    );
    assert.ok(domainMapping, "expected Cloud Run DomainMapping");
    assert.equal(domainMapping.inputs.name, "billing.ordinality.dev");
    assert.equal(domainMapping.inputs.spec.routeName, "pqvcs-billing-service");

    const dnsRecord = createdResources.find((r) => r.type === "gcp:dns/recordSet:RecordSet");
    assert.ok(dnsRecord, "expected Cloud DNS CNAME RecordSet");
    assert.equal(dnsRecord.inputs.managedZone, "ordinality-dev-zone");
    assert.equal(dnsRecord.inputs.name, "billing.ordinality.dev.");
    assert.equal(dnsRecord.inputs.type, "CNAME");
    assert.deepEqual(dnsRecord.inputs.rrdatas, ["ghs.googlehosted.com."]);
});
