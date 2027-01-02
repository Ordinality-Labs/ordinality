import * as pulumi from "@pulumi/pulumi";
import * as gcp from "@pulumi/gcp";
import * as github from "@pulumi/github";

const WIF_POOL_NAME_RE =
    /^projects\/[^/\s<>]+\/locations\/[^/\s<>]+\/workloadIdentityPools\/[^/\s<>]+$/;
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

function requireStitchApiUrl(raw: string | undefined): string {
    const value = raw?.trim() ?? "";
    if (!value) {
        throw new Error(
            "Missing required Pulumi config `stitchApiUrl`. Set it with:\n" +
                "  pulumi config set stitchApiUrl https://<YOUR_STITCH_INGESTION_HOST>/v1/snapshots",
        );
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
    if (parsed.username || parsed.password) {
        throw new Error(
            `Invalid Pulumi config \`stitchApiUrl\` (${value}). Embedded credentials are not allowed; keep \`STITCH_API_KEY\` in GitHub Actions secrets.`,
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
const stitchApiUrl = requireStitchApiUrl(cfg.get("stitchApiUrl"));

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

// Isolated pqvcs-billing-service deployment on GCP Cloud Run.
// Decoupled from SpannerCG/Stitch WIF provisioning via `manageBillingService` (defaults to false)
// so operators can safely preview/apply WIF and GitHub Actions variables without modifying
// billing Cloud Run, Artifact Registry, GCS, Secret Manager, or DNS resources.
// Keeps the ML-DSA-87 vendor root signing key isolated in GCP Secret Manager
// and outside the ordinality.dev Cloudflare Worker and customer appliances.
const manageBillingService = cfg.getBoolean("manageBillingService") ?? false;

export const outProjectId = projectId;
export const outRegion = region;
export const outSpannerInstance = spannerInstance.name;
export const outSpannerState = spannerInstance.state;
export const outSpannercgIndexServiceAccountEmail = spannercgIndexServiceAccount.email;
export const outGithubRepository = githubRepo.fullName;
export const outWifIndexPrincipal = wifIndexPrincipal;
export const outStitchApiUrlConfigured = Boolean(stitchApiUrl);
export const outManageBillingService = manageBillingService;
export let outBillingServiceName: pulumi.Output<string> | undefined;
export let outBillingServiceUrl: pulumi.Output<string> | undefined;
export let outBillingServiceAccountEmail: pulumi.Output<string> | undefined;
export let outBillingStateBucket: pulumi.Output<string> | undefined;
export let outBillingDomain: pulumi.Output<string> | undefined;
export let outBillingDnsTarget: string | undefined;
export let outBillingArtifactRegistry: pulumi.Output<string> | undefined;

if (manageBillingService) {
    const runApi = new gcp.projects.Service("run-api", {
        project: projectId,
        service: "run.googleapis.com",
        disableOnDestroy: false,
    });

    const secretManagerApi = new gcp.projects.Service("secretmanager-api", {
        project: projectId,
        service: "secretmanager.googleapis.com",
        disableOnDestroy: false,
    });

    const artifactRegistryApi = new gcp.projects.Service("artifactregistry-api", {
        project: projectId,
        service: "artifactregistry.googleapis.com",
        disableOnDestroy: false,
    });

    const storageApi = new gcp.projects.Service("storage-api", {
        project: projectId,
        service: "storage.googleapis.com",
        disableOnDestroy: false,
    });

    const billingDomain = (cfg.get("billingDomain") ?? "billing.ordinality.dev").trim();
    const billingAllowedOrigin = (cfg.get("billingAllowedOrigin") ?? "https://ordinality.dev").trim();
    const billingStripeTeamPriceId = (cfg.get("stripeTeamPriceId") ?? "price_team_annual").trim();
    const billingDnsZoneName = cfg.get("billingDnsZoneName")?.trim();
    const billingStateObject = (cfg.get("billingStateObject") ?? "billing-state.json").trim();

    const billingArtifactRepo = new gcp.artifactregistry.Repository(
        "pqvcs-billing-repo",
        {
            project: projectId,
            location: region,
            repositoryId: "pqvcs-billing",
            format: "DOCKER",
            description: "Container images for the isolated pqvcs-billing-service Cloud Run deployment.",
        },
        { dependsOn: [artifactRegistryApi] },
    );

    const billingImage =
        cfg.get("billingImage")?.trim() ||
        pulumi.interpolate`${region}-docker.pkg.dev/${projectId}/${billingArtifactRepo.repositoryId}/pqvcs-billing-service:latest`;

    const billingServiceAccount = new gcp.serviceaccount.Account(
        "pqvcs-billing-service-sa",
        {
            accountId: "pqvcs-billing-service",
            project: projectId,
            displayName: "Ordinality Billing & ML-DSA-87 License Service",
            description:
                "Dedicated least-privilege runtime service account for pqvcs-billing-service on Cloud Run.",
        },
        { dependsOn: [iamApi] },
    );

    const billingStateBucket = new gcp.storage.Bucket(
        "pqvcs-billing-state",
        {
            name: `${projectId}-billing-state`,
            project: projectId,
            location: region.toUpperCase(),
            uniformBucketLevelAccess: true,
            publicAccessPrevention: "enforced",
            versioning: {
                enabled: true,
            },
        },
        {
            protect: true,
            dependsOn: [storageApi],
        },
    );

    new gcp.storage.BucketIAMMember(
        "pqvcs-billing-state-bucket-writer",
        {
            bucket: billingStateBucket.name,
            role: "roles/storage.objectUser",
            member: pulumi.interpolate`serviceAccount:${billingServiceAccount.email}`,
        },
        { dependsOn: [billingStateBucket, billingServiceAccount] },
    );

    const billingSecretSpecs = [
        {
            resourceName: "pqvcs-license-signing-key",
            secretId: "pqvcs-license-signing-key",
            label: "ml-dsa-87-vendor-root",
        },
        {
            resourceName: "stripe-secret-key",
            secretId: "stripe-secret-key",
            label: "stripe-api",
        },
        {
            resourceName: "stripe-webhook-secret",
            secretId: "stripe-webhook-secret",
            label: "stripe-webhook",
        },
        {
            resourceName: "pqvcs-portal-token-secret",
            secretId: "pqvcs-portal-token-secret",
            label: "portal-hmac",
        },
    ] as const;

    const billingSecrets: Record<string, gcp.secretmanager.Secret> = {};
    const billingSecretIamBindings: gcp.secretmanager.SecretIamMember[] = [];

    for (const spec of billingSecretSpecs) {
        const secret = new gcp.secretmanager.Secret(
            spec.resourceName,
            {
                project: projectId,
                secretId: spec.secretId,
                replication: { auto: {} },
                labels: {
                    service: "pqvcs-billing-service",
                    purpose: spec.label,
                },
            },
            { dependsOn: [secretManagerApi] },
        );
        billingSecrets[spec.secretId] = secret;

        billingSecretIamBindings.push(
            new gcp.secretmanager.SecretIamMember(
                `${spec.resourceName}-accessor`,
                {
                    project: projectId,
                    secretId: secret.secretId,
                    role: "roles/secretmanager.secretAccessor",
                    member: pulumi.interpolate`serviceAccount:${billingServiceAccount.email}`,
                },
                { dependsOn: [secret, billingServiceAccount] },
            ),
        );
    }

    const billingCloudRunService = new gcp.cloudrunv2.Service(
        "pqvcs-billing-service",
        {
            name: "pqvcs-billing-service",
            project: projectId,
            location: region,
            ingress: "INGRESS_TRAFFIC_ALL",
            template: {
                serviceAccount: billingServiceAccount.email,
                scaling: {
                    minInstanceCount: 0,
                    maxInstanceCount: 10,
                },
                volumes: [
                    {
                        name: "license-signing-key",
                        secret: {
                            secret: billingSecrets["pqvcs-license-signing-key"].secretId,
                            defaultMode: 0o400,
                            items: [
                                {
                                    version: "latest",
                                    path: "key.txt",
                                },
                            ],
                        },
                    },
                ],
                containers: [
                    {
                        image: billingImage,
                        ports: {
                            containerPort: 8080,
                        },
                        envs: [
                            {
                                name: "PQVCS_BILLING_BIND",
                                value: "0.0.0.0:8080",
                            },
                            {
                                name: "PQVCS_BILLING_ALLOWED_ORIGIN",
                                value: billingAllowedOrigin,
                            },
                            {
                                name: "PQVCS_LICENSE_SIGNING_KEY_FILE",
                                value: "/run/secrets/license-signing-key/key.txt",
                            },
                            {
                                name: "PQVCS_BILLING_GCS_BUCKET",
                                value: billingStateBucket.name,
                            },
                            {
                                name: "PQVCS_BILLING_GCS_OBJECT",
                                value: billingStateObject,
                            },
                            {
                                name: "STRIPE_TEAM_PRICE_ID",
                                value: billingStripeTeamPriceId,
                            },
                            {
                                name: "STRIPE_SECRET_KEY",
                                valueSource: {
                                    secretKeyRef: {
                                        secret: billingSecrets["stripe-secret-key"].secretId,
                                        version: "latest",
                                    },
                                },
                            },
                            {
                                name: "STRIPE_WEBHOOK_SECRET",
                                valueSource: {
                                    secretKeyRef: {
                                        secret: billingSecrets["stripe-webhook-secret"].secretId,
                                        version: "latest",
                                    },
                                },
                            },
                            {
                                name: "PQVCS_PORTAL_TOKEN_SECRET",
                                valueSource: {
                                    secretKeyRef: {
                                        secret: billingSecrets["pqvcs-portal-token-secret"].secretId,
                                        version: "latest",
                                    },
                                },
                            },
                        ],
                        volumeMounts: [
                            {
                                name: "license-signing-key",
                                mountPath: "/run/secrets/license-signing-key",
                            },
                        ],
                        startupProbe: {
                            httpGet: {
                                path: "/healthz",
                                port: 8080,
                            },
                            initialDelaySeconds: 2,
                            periodSeconds: 5,
                            failureThreshold: 6,
                        },
                        livenessProbe: {
                            httpGet: {
                                path: "/healthz",
                                port: 8080,
                            },
                            periodSeconds: 30,
                            failureThreshold: 3,
                        },
                    },
                ],
            },
        },
        {
            dependsOn: [
                runApi,
                billingServiceAccount,
                billingStateBucket,
                ...billingSecretIamBindings,
            ],
        },
    );

    new gcp.cloudrunv2.ServiceIamMember(
        "pqvcs-billing-service-public-invoker",
        {
            project: projectId,
            location: region,
            name: billingCloudRunService.name,
            role: "roles/run.invoker",
            member: "allUsers",
        },
        { dependsOn: [billingCloudRunService] },
    );

    const billingDomainMapping = new gcp.cloudrun.DomainMapping(
        "pqvcs-billing-domain-mapping",
        {
            name: billingDomain,
            location: region,
            project: projectId,
            metadata: {
                namespace: projectId,
            },
            spec: {
                routeName: billingCloudRunService.name,
            },
        },
        { dependsOn: [billingCloudRunService] },
    );

    const billingDnsTarget = "ghs.googlehosted.com.";
    if (billingDnsZoneName) {
        const dnsApi = new gcp.projects.Service("dns-api", {
            project: projectId,
            service: "dns.googleapis.com",
            disableOnDestroy: false,
        });
        new gcp.dns.RecordSet(
            "pqvcs-billing-dns-cname",
            {
                project: projectId,
                managedZone: billingDnsZoneName,
                name: billingDomain.endsWith(".") ? billingDomain : `${billingDomain}.`,
                type: "CNAME",
                ttl: 300,
                rrdatas: [billingDnsTarget],
            },
            { dependsOn: [dnsApi, billingDomainMapping] },
        );
    }

    outBillingServiceName = billingCloudRunService.name;
    outBillingServiceUrl = billingCloudRunService.uri;
    outBillingServiceAccountEmail = billingServiceAccount.email;
    outBillingStateBucket = billingStateBucket.name;
    outBillingDomain = billingDomainMapping.name;
    outBillingDnsTarget = billingDnsTarget;
    outBillingArtifactRegistry = pulumi.interpolate`${region}-docker.pkg.dev/${projectId}/${billingArtifactRepo.repositoryId}`;
}
