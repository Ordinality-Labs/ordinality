# Security Policy

## Supported versions

Ordinality has no supported numbered release yet. Until releases begin, security
fixes are made on `master`; no other branch, tag, or prerelease build is supported.
Once numbered releases begin, only the latest release is supported unless this file
says otherwise.

| Version | Supported |
| --- | --- |
| `master` | Yes |
| Numbered releases before the first supported release | No |

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Security Advisories:

<https://github.com/danielrwhitaker/ordinality/security/advisories/new>

Do **not** open a public issue, discussion, or pull request for a vulnerability.
Please use the private advisory even when the proof of concept is incomplete; the
maintainers can help assess whether the report is a security issue.

Include as much of the following as you can:

- the commit, version, or build affected, and the platform you tested;
- the component or interface affected;
- steps to reproduce, a proof of concept, or a crashing input;
- the security impact and the attacker capabilities required;
- relevant logs or output, with secrets removed;
- whether the issue is already public or being exploited, if known;
- any coordinated-disclosure constraints or proposed remediation.

The maintainers will use the private advisory to investigate, develop a fix, and
coordinate disclosure with you.
