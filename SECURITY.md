# Security policy

## Reporting a vulnerability

Report it privately through [GitHub private vulnerability reporting](https://github.com/ruslanpylypiuk/Kube-RBAC-Guard/security/advisories/new). Do not open a public issue, pull request or discussion about it.

Include the version or commit, the steps that reproduce it, and what an attacker could do with it. The report and the fix stay private until a release ships the fix, and then a GitHub security advisory describes it.

## Supported versions

Fixes go into a new release. Earlier releases get no backports.

## Verifying a release

Release images are signed and carry build provenance and SBOM attestations. The checksums of the release binaries are signed, and each binary's archive has a build provenance attestation. [Verify a release](docs/deploy.md#verify-a-release) shows how to check them.
