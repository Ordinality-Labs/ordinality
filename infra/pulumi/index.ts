import * as pulumi from "@pulumi/pulumi";
import * as gcp from "@pulumi/gcp";

const gcpConfig = new pulumi.Config("gcp");
const cfg = new pulumi.Config();

const projectId = gcpConfig.require("project");
const region = gcpConfig.get("region") ?? "us-central1";
const instanceName = cfg.get("spannerInstanceName") ?? "spannercg-free";
const spannerConfig = cfg.get("spannerConfig") ?? "regional-us-central1";

// Keep core APIs enabled and safe from accidental destruction.
const spannerApi = new gcp.projects.Service("spanner-api", {
    project: projectId,
    service: "spanner.googleapis.com",
    disableOnDestroy: false,
});

const billingBudgetsApi = new gcp.projects.Service("billing-budgets-api", {
    project: projectId,
    service: "billingbudgets.googleapis.com",
    disableOnDestroy: false,
});

const iamApi = new gcp.projects.Service("iam-api", {
    project: projectId,
    service: "iam.googleapis.com",
    disableOnDestroy: false,
});

// Existing 90-day free-trial SpannerCG instance.
// Before first `pulumi up`, import it so Pulumi adopts it without recreating:
//   pulumi import gcp:spanner/instance:Instance spannercg-free ordinality-spannercg/spannercg-free
const spannerInstance = new gcp.spanner.Instance(
    "spannercg-free",
    {
        name: instanceName,
        project: projectId,
        config: spannerConfig,
        displayName: "SpannerCG Ordinality",
        instanceType: "FREE_INSTANCE",
    },
    {
        protect: true,
        dependsOn: [spannerApi],
    },
);

// Dedicated least-privilege write service account for `GCP_WIF_INDEX_SERVICE_ACCOUNT`.
// Read-only status queries remain isolated on `GCP_WIF_SERVICE_ACCOUNT`.
const githubRepository = cfg.get("githubRepository") ?? "Ordinality-Labs/ordinality";
const githubRef = cfg.get("githubRef") ?? "refs/heads/main";
const spannercgIndexSaId = cfg.get("spannercgIndexServiceAccountId") ?? "spannercg-index-writer";
const spannercgIndexSpannerRole = cfg.get("spannercgIndexSpannerRole") ?? "roles/spanner.databaseUser";
const wifPoolName = cfg.get("wifPoolName");

const spannercgIndexServiceAccount = new gcp.serviceaccount.Account(
    "spannercg-index-writer",
    {
        accountId: spannercgIndexSaId,
        project: projectId,
        displayName: "SpannerCG CI Index Writer",
        description:
            "Dedicated least-privilege write service account for SpannerCG SCIP and incremental indexing from Ordinality-Labs/ordinality main.",
    },
    { dependsOn: [iamApi] },
);

new gcp.spanner.InstanceIAMMember(
    "spannercg-index-writer-instance-role",
    {
        project: projectId,
        instance: spannerInstance.name,
        role: spannercgIndexSpannerRole,
        member: pulumi.interpolate`serviceAccount:${spannercgIndexServiceAccount.email}`,
    },
    { dependsOn: [spannerInstance, spannercgIndexServiceAccount] },
);

if (wifPoolName) {
    new gcp.serviceaccount.IAMMember(
        "spannercg-index-writer-wif-main",
        {
            serviceAccountId: spannercgIndexServiceAccount.name,
            role: "roles/iam.workloadIdentityUser",
            member: `principal://iam.googleapis.com/${wifPoolName}/subject/repo:${githubRepository}:ref:${githubRef}`,
        },
        { dependsOn: [spannercgIndexServiceAccount] },
    );
}

// Optional billing budget alert (set `billingAccountId` in Pulumi config when ready).
const billingAccountId = cfg.get("billingAccountId");
const budgetAmountUsd = cfg.get("budgetAmountUsd") ?? "10";

if (billingAccountId) {
    new gcp.billing.Budget(
        "ordinality-monthly-budget",
        {
            billingAccount: billingAccountId,
            displayName: "Ordinality SpannerCG Safety Budget",
            budgetFilter: {
                projects: [`projects/${projectId}`],
            },
            amount: {
                specifiedAmount: {
                    currencyCode: "USD",
                    units: budgetAmountUsd,
                },
            },
            thresholdRules: [
                { thresholdPercent: 0.5 },
                { thresholdPercent: 0.8 },
                { thresholdPercent: 1.0 },
            ],
        },
        { dependsOn: [billingBudgetsApi] },
    );
}

export const outProjectId = projectId;
export const outRegion = region;
export const outSpannerInstance = spannerInstance.name;
export const outSpannerState = spannerInstance.state;
export const outSpannercgIndexServiceAccountEmail = spannercgIndexServiceAccount.email;
