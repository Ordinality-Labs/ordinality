import * as policy from "@pulumi/policy";

new policy.PolicyPack("ordinality-baseline-policy", {
    policies: [
        {
            name: "spanner-instance-protected",
            description: "Spanner instances must keep deletion protection enabled in Pulumi.",
            enforcementLevel: "mandatory",
            validateResource: (args, reportViolation) => {
                if (args.type === "gcp:spanner/instance:Instance") {
                    if (!args.opts.protect) {
                        reportViolation("Spanner instance must set protect: true.");
                    }
                }
            },
        },
        {
            name: "gcp-service-no-destroy",
            description: "Managed GCP APIs must set disableOnDestroy: false.",
            enforcementLevel: "mandatory",
            validateResource: (args, reportViolation) => {
                if (args.type === "gcp:projects/service:Service") {
                    if (args.props.disableOnDestroy !== false) {
                        reportViolation("gcp.projects.Service must set disableOnDestroy: false.");
                    }
                }
            },
        },
        {
            name: "r2-bucket-protected",
            description: "Cloudflare R2 buckets must set protect: true.",
            enforcementLevel: "mandatory",
            validateResource: (args, reportViolation) => {
                if (args.type === "cloudflare:index/r2Bucket:R2Bucket") {
                    if (!args.opts.protect) {
                        reportViolation("Cloudflare R2 bucket must set protect: true.");
                    }
                }
            },
        },
    ],
});
