import * as pulumi from "@pulumi/pulumi";
import * as gcp from "@pulumi/gcp";
import * as github from "@pulumi/github";

const WIF_POOL_NAME_RE =
    /^projects\/[^/\s]+\/locations\/[^/\s]+\/workloadIdentityPools\/[^/\s]+$/;
const GITHUB_REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const PLACEHOLDER_HOST_RE =
    /(?:^|\.)(?:example|example\.com|example\.org|example\.net|invalid|localhost|localdomain)$/i;

function requireWifPoolName(raw: string | undefined): string {
    const value = raw?.trim() ?? "";
    if (!value) {
        throw new Error(
            "Missing required Pulumi config `wifPoolName`. Set it with:\n" +
                "  pulumi config set wifPoolName projects/<PROJECT_NUMBER>/locations/global/workloadIdentityPools/<POOL_ID>",
        );
    }
    if (!WIF_POOL_NAME_RE.test(value)) {
        throw new Error(
            `Invalid Pulumi config \`wifPoolName\` (${value}). Expected resource path: ` +
                "projects/<PROJECT_NUMBER>/locations/<LOCATION>/workloadIdentityPools/<POOL_ID>",
        );
    }
    return value;
}

function parseGithubRepository(raw: string): { owner: string; repo: string; fullName: string } {
    const value = raw.trim();
    if (!GITHUB_REPO_RE.test(value)) {
        throw new Error(
            `Invalid Pulumi config \`githubRepository\` (${value}). Expected "owner/repo" format.`,
        );
    }
    const [owner, repo] = value.split("/");
    return { owner, repo, fullName: value };
}

function validateGithubRef(raw: string): string {
    const value = raw.trim();
    if (!value.startsWith("refs/heads/") || value.length <= "refs/heads/".length || value.includes("*")) {
        throw new Error(
            `Invalid Pulumi config \`githubRef\` (${value}). Expected a concrete branch ref such as "refs/heads/main".`,
        );
    }
    return value;
}

function validateStitchApiUrl(raw: string | undefined): string | undefined {
    const value = raw?.trim() ?? "";
    if (!value) {
        return undefined;
    }
    let parsed: URL;
    try {
        parsed = new URL(value);
    } catch {
        throw new Error(
            `Invalid Pulumi config \`stitchApiUrl\` (${value}). Expected a valid https:// URL.`,
        );
    }
    if (parsed.protocol !== "https:" || !parsed.hostname) {
        throw new Error(
            `Invalid Pulumi config \`stitchApiUrl\` (${value}). Must use https:// with a non-empty hostname.`,
        );
    }
    if (PLACEHOLDER_HOST_RE.test(parsed.hostname)) {
        throw new Error(
            `Invalid Pulumi config \`stitchApiUrl\` (${value}). Placeholder or localhost hosts are not allowed.`,
        );
    }
    return value;
}

const gcpConfig = new pulumi.Config("gcp");
const githubConfig = new pulumi.Config("github");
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
const githubRepo = parseGithubRepository(cfg.get("githubRepository") ?? "Ordinality-Labs/ordinality");
const githubRef = validateGithubRef(cfg.get("githubRef") ?? "refs/heads/main");
const spannercgIndexSaId = cfg.get("spannercgIndexServiceAccountId") ?? "spannercg-index-writer";
const spannercgIndexSpannerRole = cfg.get("spannercgIndexSpannerRole") ?? "roles/spanner.databaseUser";
const wifPoolName = requireWifPoolName(cfg.get("wifPoolName"));
const wifIndexPrincipal = `principal://iam.googleapis.com/${wifPoolName}/subject/repo:${githubRepo.fullName}:ref:${githubRef}`;
const stitchApiUrl = validateStitchApiUrl(cfg.get("stitchApiUrl"));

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

new gcp.serviceaccount.IAMMember(
    "spannercg-index-writer-wif-main",
    {
        serviceAccountId: spannercgIndexServiceAccount.name,
        role: "roles/iam.workloadIdentityUser",
        member: wifIndexPrincipal,
    },
    { dependsOn: [spannercgIndexServiceAccount] },
);

// Manage non-secret GitHub Actions repository variables from the same Pulumi stack.
// Auth uses `GITHUB_TOKEN` (env) or `pulumi config set --secret github:token ...`.
// Never manage `STITCH_API_KEY` as a plaintext repository variable.
const githubToken = githubConfig.getSecret("token");
const githubProvider = new github.Provider("github", {
    owner: githubRepo.owner,
    ...(githubToken ? { token: githubToken } : {}),
});

new github.ActionsVariable(
    "github-var-gcp-wif-index-service-account",
    {
        repository: githubRepo.repo,
        variableName: "GCP_WIF_INDEX_SERVICE_ACCOUNT",
        value: spannercgIndexServiceAccount.email,
    },
    {
        provider: githubProvider,
        dependsOn: [spannercgIndexServiceAccount],
    },
);

if (stitchApiUrl) {
    new github.ActionsVariable(
        "github-var-stitch-api-url",
        {
            repository: githubRepo.repo,
            variableName: "STITCH_API_URL",
            value: stitchApiUrl,
        },
        {
            provider: githubProvider,
        },
    );
} else {
    pulumi.log.warn(
        "Pulumi config `stitchApiUrl` is unset; `STITCH_API_URL` will not be managed in GitHub Actions variables " +
            "and Stitch Loop Sync will remain in --dry-run fallback until `pulumi config set stitchApiUrl https://...` is configured.",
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
export const outGithubRepository = githubRepo.fullName;
export const outWifIndexPrincipal = wifIndexPrincipal;
export const outStitchApiUrlConfigured = Boolean(stitchApiUrl);
