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
