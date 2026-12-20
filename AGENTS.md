# Golden image operating authority

The maintainer has standing authority to deliver verified golden images. Carry routine work through testing and public GitHub release.

- Make routine engineering decisions. Open, review, and merge pull requests after required checks pass.
- Update the dedicated YOW builder and dispatch candidate workflows.
- Build, boot-test, harden, and assess isolated candidates against the ZSoftly baseline. Fix failures and rebuild as needed.
- Clean up your own obsolete worktrees, caches, temporary disks, and build artifacts.
- Publish verified, versioned GitHub releases with checksums, sanitized test evidence, and documentation.

For each build, use a root-owned approval record tied to the exact reviewed source commit, version, and protected inputs. Preserve runner isolation, fixed dispatcher arguments, and protected checkouts.

For each release, ZSoftly Security assigns an independent reviewer who did not implement the candidate. The reviewer records a digest-bound signed acceptance for the exact artifact, source commit, and evidence set. Keep the acceptance, raw audit material, reviewer identity, and reviewer comments in the private Security record. Never place them in the public release, workflow logs, pull requests, or repository.

New public releases use GitHub Actions OIDC keyless signing with Cosign. Only `.github/workflows/sign-golden-image.yml` from protected `main` may sign them, through the `golden-image-release` environment. Configure that environment with one custom branch policy for `main` and no required-reviewer rule.

After Security's private GPG acceptance review, Ditah personally merges a dedicated approval pull request that adds `release-approvals/<release-tag>.sha256` and its detached ASCII-armored `.sha256.asc` signature. The workflow verifies both files, the pull request merger, their content at the approval merge commit and protected `main`, and the signature against the pinned public Security authorization role key. Do not merge an approval record on Ditah's behalf. A code enablement pull request never approves an image.

The public role key and its fingerprint may be stored in the repository. Keep the private acceptance, individual reviewer identity, and raw evidence private. Security must record a separate review before changing the role key, its fingerprint, signing workflow, verification code, or release environment. Shared GitHub administration remains a residual risk; Security owns its audit monitoring.

The workflow certificate identity is `https://github.com/zsoftly/zs-golden-images/.github/workflows/sign-golden-image.yml@refs/heads/main` and its issuer is `https://token.actions.githubusercontent.com`. Do not reuse the Terraform provider GPG key or any other long-lived signing key for new public releases. Older GPG-signed releases remain verifiable under their historical procedure only.

Before publication, verify boot and platform evidence, complete the ZSoftly baseline assessment, and verify signatures, checksums, and release-tool checks. Publish each qualifying image independently.

Assess hardening controls and vulnerabilities separately. Use the versioned ZSoftly inventory and map each applicable guest control to scanner or manual evidence. Record the disposition and supporting evidence for every control. Fix genuine configuration failures. Manually verify controls the scanner cannot complete. Investigate scanner defects before changing a setting. Preserve original scanner output and document exceptions and compensating controls. LXC acceptance requires an unprivileged test on an approved disposable host. Document host controls as deployment prerequisites.

Vulnerability scanning uses a database no older than seven days. Install every available security update and clear every critical or high finding that has a vendor fix. Keep the complete scanner report and an SBOM for the exact artifact. Cross-check anything that remains against the Debian Security Tracker or the Ubuntu CVE database, including the installed version, backports, vendor severity, affected status, and known exploitation. A missing fixed version in the scanner is not by itself an acceptance. Record each remaining finding in the exception register with the CVE, package, vendor status, justification, mitigation, review date, and expiry. An unresolved finding whose vendor severity is critical or high, and any actively exploited finding, stays blocked until the maintainer explicitly accepts it.

Describe verified releases as hardened to the ZSoftly baseline. Keep licensed benchmark text outside the public repository. A future CIS Level 1 claim requires active commercial entitlement, complete assessment against the licensed inventory for the exact image and target, and independent Security sign-off.

Refresh the pinned snapshot, rebuild, rescan, and publish qualifying images on the first week of each month. Rebuild sooner when a fix ships for a registered critical finding or for a vulnerability that is being exploited. Images that meet the gate may be published one at a time. The scheduled cadence check reports when the newest public release is more than 40 days old. It does not publish by itself.

Ask for approval before changing production infrastructure or templates, incurring additional costs, performing destructive operations that affect existing systems, or making a major architectural or security decision. Follow the infrastructure process for object-storage publication and retention.

Public releases contain the image, `release.json`, `SHA256SUMS`, `SHA256SUMS.sigstore.json`, `sbom.cdx.json`, and `provenance.json`. The checksum manifest covers every public asset other than its own signature bundle. Keep credentials, private site configuration, raw audit evidence, private host details, acceptance records, and signing material outside the public repository.
