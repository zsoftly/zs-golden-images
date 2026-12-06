# Golden image operating authority

The maintainer has standing authority to deliver verified golden images. Carry routine work through testing and public GitHub release.

- Make routine engineering decisions. Open, review, and merge pull requests after required checks pass.
- Update the dedicated YOW builder and dispatch candidate workflows.
- Build, boot-test, harden, and run CIS scans on isolated candidates. Fix failures and rebuild as needed.
- Clean up your own obsolete worktrees, caches, temporary disks, and build artifacts.
- Publish verified, versioned GitHub releases with checksums, sanitized test evidence, and documentation.

For each build, use a root-owned approval record tied to the exact reviewed source commit, version, and protected inputs. Preserve runner isolation, fixed dispatcher arguments, and protected checkouts.

For each release, obtain a digest-bound acceptance approval from an independently trusted reviewer and have an independently trusted release signer sign the bundle. Verify the required boot and platform evidence, complete applicable CIS Level 1 coverage, signatures, checksums, and release-tool checks before publication.

CIS Level 1 and vulnerability scanning are separate gates. CIS Level 1 does not require zero CVEs. A justified configuration exception is acceptable when the assessment records the control, the evidence, and the reason. Account for every applicable benchmark control. Fix genuine configuration failures. Manually verify controls the scanner cannot complete. Investigate scanner defects before changing a setting. Document exceptions, compensating controls, and LXC controls that belong to the Proxmox host. Do not weaken a control or edit scanner output to produce a pass.

Vulnerability scanning uses a database no older than seven days. Install every available security update and clear every critical or high finding that has a vendor fix. Keep the complete scanner report and an SBOM for the exact artifact. Cross-check anything that remains against the Debian Security Tracker or the Ubuntu CVE database, including the installed version, backports, vendor severity, affected status, and known exploitation. A missing fixed version in the scanner is not by itself an acceptance. Record each remaining finding in the exception register with the CVE, package, vendor status, justification, mitigation, review date, and expiry. An unresolved finding whose vendor severity is critical or high, and any actively exploited finding, stays blocked until the maintainer explicitly accepts it.

Public text must not say that an image is CIS certified, CIS compliant, or free of vulnerabilities. CIS benchmark materials are licensed by the Center for Internet Security. Describe the work as an assessment against the named benchmark, level, and profile, and include the exceptions.

Refresh the pinned snapshot, rebuild, rescan, and publish qualifying images on the first week of each month. Rebuild sooner when a fix ships for a registered critical finding or for a vulnerability that is being exploited. Images that meet the gate may be published one at a time. The scheduled cadence check reports when the newest public release is more than 40 days old. It does not publish by itself.

Ask for approval before changing production infrastructure or templates, incurring additional costs, performing destructive operations that affect existing systems, or making a major architectural or security decision. Follow the infrastructure process for object-storage publication and retention.

Keep credentials, private site configuration, raw audit evidence, private host details, and signing material outside the public repository.
