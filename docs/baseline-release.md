# ZSoftly hardening baseline and public releases

## Hardening baseline evidence

Assess each candidate against the [ZSoftly hardening baseline inventory](../audit/zsoftly-hardening-baseline-v1.json). The catalog gives each guest control a stable ID, its applicable targets, and a scanner or manual check reference. Keep the completed assessment and supporting evidence in the private approval directory.

1. Build and boot the candidate on its intended platform in an isolated test environment. Record the artifact SHA-256 before testing. Verify `/etc/golden-image-hardening.json` identifies ZSoftly v1 from the booted candidate. Earlier build records may be used for internal tests. Use fresh evidence for the rebuilt image presented for release.
2. Assess the controls for the exact operating system and target. Use scanner mappings to locate evidence and verify the manual controls separately. Resolve failed applicable controls and repeat the assessment after rebuilding or recapturing the image.
3. Sign the private acceptance with `schema_version: 2`. Bind the control inventory, dispositions, and supporting files by SHA-256. Reference one coverage report from `checks.zsoftly_baseline_coverage.evidence` and reference the remediation evidence from `checks.zsoftly_baseline_remediation.evidence`. Preserve original scanner results alongside the reviewer's dispositions.

The assessment report has `schema_version: 1`, `coverage: complete`, `raw_provenance: verified`, `promotion_allowed: true`, the exact `target` and `artifact_sha256`, a `hardening_baseline` object, and a `controls` map. The `hardening_baseline` object identifies `name: zsoftly-hardened`, `version: v1`, and the catalog's `inventory_sha256`.

Use one map entry for each catalog control that applies to the target. Each entry records the catalog's `scanner_check`, a `disposition`, and an `evidence_sha256` listed in the signed acceptance. Use `passed` for verified results, `manual_verified` for manual evidence, and `not_applicable` for controls outside the guest's configuration. Include a rationale for every disposition other than `passed`.

The catalog's `scanner_check` values identify evidence categories. Collect the raw output of the [runtime checks](../ansible/roles/runtime_checks/tasks/main.yml) on the exact guest and supplement it where the role covers only part of a control.

| Check                      | Evidence to verify                                                                                                                                  |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `account-policy`           | Account and group policy, credential lock state, and ownership and mode of account databases. Record lock state without collecting password hashes. |
| `apparmor-policy`          | `aa-status` on the booted VM, including the expected enforced profiles.                                                                             |
| `effective-ssh-policy`     | Effective `sshd -T` results and, for LXC, the SSH service and socket activation checks.                                                             |
| `filesystem-module-policy` | Runtime mount options and fstab checks. Review the guest module deny rules and their effective `modprobe -n` results.                               |
| `firewall-policy`          | Verify the firewall baseline unit and effective rules on the booted VM.                                                                             |
| `journal-permissions`      | Verify journal storage configuration, ownership, and modes on the booted guest.                                                                     |
| `listening-services`       | Compare the enabled services and listening sockets with the expected inventory for the guest.                                                       |
| `pam-password-policy`      | PAM runtime validation and effective password quality settings.                                                                                     |
| `sysctl-baseline`          | The runtime role's per-setting VM assertions.                                                                                                       |
| `time-synchronization`     | Chrony service state and evidence of an active time source from `chronyc tracking` and `chronyc sources`.                                           |

Describe accepted images as hardened to the ZSoftly baseline. A CIS Level 1 claim requires active commercial entitlement, complete evidence against the licensed inventory for the exact image and target, and independent Security sign-off. Keep licensed benchmark text outside the public repository and release.

## Independent Security acceptance

ZSoftly Security assigns an independent reviewer who did not implement the candidate. The reviewer verifies the exact artifact SHA-256, source commit, baseline assessment, vulnerability report, SBOM, platform evidence, and native smoke evidence. The signed acceptance binds those inputs to the candidate digest and expiration date.

Keep the acceptance record, raw reports, reviewer identity, and review comments in the private Security record for the image. Public releases contain sanitized metadata only. A GitHub workflow log, pull request approval, build completion, or a checksum alone is not independent acceptance.

## Vulnerability evidence

Vulnerability review is a separate release gate.

1. Build from a current pinned snapshot so the image contains the security updates available at that snapshot.
2. Scan the exact artifact with a database no older than seven days. Keep the complete Trivy JSON report and generate an SBOM. Bind both hashes to `vulnerability_scan`. The release tool matches critical and high findings in the report to the residual register by CVE, package, and scanner severity.
3. Patch every critical or high finding that has a fixed package version, then scan the new artifact again.
4. For each remaining critical or high finding, compare the installed version with the [Debian Security Tracker](https://security-tracker.debian.org/tracker/) or the [Ubuntu CVE database](https://ubuntu.com/security/cves). Record vendor status, vendor severity, whether a backport already covers the installed version, and whether the vulnerability is being exploited.
5. Remove a vulnerable package when the image does not need it.
6. Put every remaining finding in `residual_findings`. The register entry has `cve`, `package`, `severity`, `vendor_status`, `vendor_severity`, `fix_available: false`, `actively_exploited`, `justification`, `mitigation`, `review_date`, and `expires`.
7. A finding the vendor rates critical or high and still calls vulnerable, and any actively exploited finding, needs `accepted: true` before publication. A scanner critical that the vendor rates minor, such as a no-DSA note, stays in the register and does not use that flag.

Refresh the snapshot and rebuild during the first week of each month. Rebuild sooner when a fix for a registered critical finding or an exploited vulnerability is published. For CVE-2026-100026, Canonical lists the Ubuntu 26.04 generic kernel fix in `7.0.0-48.48`. Verify the installed module package and running kernel on each Ubuntu VM candidate, then bind that evidence to the image digest. The existing snapshot watch for ABI 45 predates this vendor determination. [Canonical CVE-2026-100026 status](https://ubuntu.com/security/CVE-2026-100026)

The 6 December Debian images were compared with the Debian Security Tracker and the CISA known-exploited catalog. None of the remaining critical or high findings are in that catalog. Debian marks most of them open with urgency not yet assigned and a no-DSA note of minor. Those stay in the register without an acceptance flag.

The VM images must keep `python3-jwt`. `cloud-init` depends on `python3-oauthlib`, which depends on `python3-jwt`. Debian `python3-oauthlib` 3.2.2 calls `jwt.encode` and `jwt.decode` with `RS256` only. It does not use `PyJWKClient`. CVE-2026-102267 is a redirect in `PyJWKClient`. CVE-2026-102268 is the PEM check. It runs when code pairs an HMAC algorithm with an asymmetric algorithm. oauthlib contains neither call pattern. CVE-2026-102266 applies from PyJWT 2.13.0. Version 2.10.1 is below 2.13.0. The library remains installed. A later caller on the image has a path to the two bugs in 2.10.1. Trixie has no security update for CVE-2026-102267 or CVE-2026-102268. The Debian VM images install `python3-jwt` `2.10.1-2+deb13u1+zs1`. The build starts from the trixie source and adds the upstream PEM-marker change and the `PyJWKClient` redirect rejection. On Debian 13, `2.10.1-2+deb13u1+zs1` replaced `2.10.1-2+deb13u1`. `import cloudinit` succeeded. The Debian container does not include `python3-jwt`.

CVE-2026-60002 is the OpenSSH client-side exception. The Debian tracker describes a use-after-free in the client when a server changes its host key during rekey. It marks trixie open with urgency not yet assigned. It records a no-DSA note of minor. The installed version is `1:10.0p1-7+deb13u4`. The scanner also reports the server and sftp packages because they share the source package. Upstream fixes it in OpenSSH 10.4. It is not in the CISA known-exploited catalog. The register entry sets vendor status to `no-dsa` and vendor severity to `minor`. It sets `fix_available: false` and `actively_exploited: false`. It does not set `accepted: true`. Review the entry on 2026-12-07. The entry expires on 2027-03-07.

## Assessed exceptions

These outcomes are recorded in the coverage report. They are not scanner passes.

Password quality requires 14 characters, four character classes, and at least one character from each class. The class minimums are `ucredit`, `lcredit`, `dcredit`, and `ocredit` set to `-1`. `minclass = 4` remains. Cloud-init's apt module writes Ubuntu's default `http://archive.ubuntu.com` and `http://security.ubuntu.com` sources on first boot unless `preserve_sources_list` is true. VM images set that flag and keep the signed HTTPS repositories in `zs-runtime.sources`.

- **Guest listeners and journal storage.** Use `ss -lntu` to record the listening sockets and record journal directory modes on the booted guest. Bind that evidence to `ZS-GI-SERVICES-001` and `ZS-GI-JOURNAL-001` respectively.
- **Guest modules.** For `ZS-GI-FILESYSTEM-001`, review the VM denylist and effective module loading policy for cramfs, freevxfs, jffs2, hfs, and hfsplus. Preserve the VM's networking and firewall dependencies when reviewing the separate network module settings.
- **SSH MaxSessions** is 4. Verify that value and `DisableForwarding yes` from the effective SSH configuration for `ZS-GI-SSH-001`.
- **Temporary filesystems on VMs.** diskimage-builder replaces `/etc/fstab` after the rootfs hooks, so the `nosuid,nodev,noexec` records are added in the finalise hook. `/tmp` uses a mount unit. systemd refuses a mount unit for the `/dev/shm` API filesystem, including one with `DefaultDependencies=no`; the image remounts the existing filesystem instead. A boot of the previous artifact confirmed the remount adds `noexec` and that `/tmp` was already mounted with it.
- **Martian logging.** The sysctl file is applied at boot with the rest of the VM baseline, but `net.ipv4.conf.all.log_martians` and `net.ipv4.conf.default.log_martians` were both 0 after the network came up. Writing 1 at that point read back as 1, so the image applies the same file again after `network-online.target`. The unit does not delay `ssh.service`: on Ubuntu that delay started SSH before cloud-init had finished the host keys. Acceptance starts the unit before it reads the live values. LXC does not set guest sysctl.
- **LXC SSH root login** stays `prohibit-password` until `45-provision-lxc-admin.yml` installs the instance administrator and removes the temporary root key. `sshd -T` reports that temporary value as `without-password`. After the cutover, and on every VM image, the effective value is `permitrootlogin no`.
- **Local password expiry checks** that require a password hash do not apply when the image has no local password. `login.defs` sets the aging defaults for any account created later. Cloud-init users are key-only. The Ubuntu user checks print nothing for a locked or empty password field, and the positive expression then fails. That is the same condition.
- **Separate `/home`, `/var`, `/var/tmp`, `/var/log`, and `/var/log/audit` partitions** do not apply to a single-filesystem cloud image. Debian skips those mount and fstab checks. Ubuntu reports a mount error and a missing fstab option. The image does not add those partitions. `noexec` on `/var` or `/home` would break logging, packages, and customer home directories.
- **Bootloader password** is not set. The pinned Ubuntu value is the placeholder `grub.pbkdf2.sha512.changethispassword`, which is not a password hash. A public image cannot ship one shared bootloader password. The operator sets that password when the image is deployed. AppArmor is still enabled on the VM kernel command line.
- **SSH account lists** are not baked in. The pinned Ubuntu check looks for a file that contains the words `AllowUsers`, `AllowGroups`, `DenyUsers`, and `DenyGroups`. The instance account is created at first boot, so a fixed `AllowUsers` line would reject it. Access is key-only SSH.
- **IPv6 router advertisements** are disabled on VM images. Guests take an IPv4 address by DHCP. Outbound traffic stays allowed, including metadata and the CloudStack virtual router. The firewall denies inbound and routed traffic and allows `22/tcp`.
- A CloudStack key-only instance logs a virtual-router password warning because the router has no password to return. A Proxmox NoCloud seed can log a cloud-init deprecation warning. Neither warning is a failed boot. Acceptance still requires `cloud-init status` to finish, an IPv4 address, and SSH as the instance user.

## Proxmox container acceptance

Proxmox writes the container address into the guest and replaces the empty `/etc/resolv.conf`. Debian containers need `ifupdown`. Proxmox writes the static address to `/etc/network/interfaces`. `networking.service` applies it. Ubuntu containers use the base `systemd-networkd` to bring up the address Proxmox configures. The reference test used an unprivileged container, `nesting=1`, and a static address on a designated test Proxmox node. systemd prints a Proxmox warning when nesting is disabled. The test containers were removed after the checks.

On 7 December 2026 the Ubuntu 26.04 archive `8cbfa89bb613c80ed397dbd5038c1deb033ffee8e1cc271eb91ce0997a7a9997` booted with `eth0` at its configured address. The guest had a default route, internal DNS, and external DNS. SSH worked before reboot and after reboot. The machine ID and SSH host key stayed the same once the first boot had finished. `chrony` was not installed. The Debian archive `d0f9d5d23099cdfc34208fd06d441d8600519aa814eee7f0a0390c05472213ae` started `sshd`. The machine ID and host key stayed stable after first boot. `eth0` stayed down because the archive omitted `ifupdown`. A reboot after installing `ifupdown` applied the configured address, the gateway, and DNS. The Debian container build includes `ifupdown`. The Debian archive above fails the network test.

For release acceptance, test the exact archive as an unprivileged container on an approved disposable host. Verify its network, DNS, guest services, SSH recovery, restart, and applicable in-container hardening controls.

For deployment, configure the container network, address, gateway, and DNS. The Proxmox operator must provide host time synchronization, AppArmor confinement, firewall enforcement, kernel module restrictions, and the appropriate kernel and filesystem policies. Apply the host's own bootloader and storage policies. Assess these prerequisites on the deployment host separately from the container image.

## Proxmox VM acceptance

The `proxmox-kvm` target uses diskimage-builder to create a QCOW2 disk. On a designated test Proxmox node, import that disk into a SeaBIOS VM and attach a NoCloud cloud-init drive. Set `ciupgrade=0` before the first boot of the acceptance clone so the assessment measures the packaged image. Test patching on a separate clone. Start the acceptance clone with a non-root user and an instance SSH public key. Verify boot, metadata, network configuration, guest-agent health, root SSH denial, and distinct clone identities. Record `proxmox_compatibility` evidence from that platform test. [Proxmox cloud-init guide](https://github.com/proxmox/pve-docs/blob/master/qm-cloud-init.adoc) · [Proxmox cloud-init implementation](https://github.com/proxmox/qemu-server/blob/master/src/PVE/QemuServer/Cloudinit.pm)

## GitHub Releases

Publish each image when its own checks pass. The Cosign workflow uses GitHub Actions OIDC and runs only as `.github/workflows/sign-golden-image.yml` on protected `main`. Configure `golden-image-release` with a custom branch rule for `main`, named Security reviewers, prevention of self-review, and administrator bypass disabled. Enable `GOLDEN_IMAGE_RELEASE_ENVIRONMENT_READY` only after verifying those protections. The Terraform provider key is outside this workflow.

Include the image, `release.json`, `SHA256SUMS`, `SHA256SUMS.sigstore.json`, `sbom.cdx.json`, and `provenance.json`. The checksum manifest covers the image, release metadata, SBOM, and provenance. The Sigstore bundle signs the manifest. Keep acceptance records and raw audit evidence private. Each asset must be smaller than 2 GiB. Public promotion checks whether immutable releases are enabled, which requires admin read access. [GitHub release asset limits](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases#storage-and-bandwidth-quotas), [GitHub immutable release setting](https://docs.github.com/en/rest/repos/repos#check-if-immutable-releases-are-enabled-for-a-repository).

The signed `release.json` and `provenance.json` identify the exact ZSoftly hardening inventory. The public test summary records baseline acceptance. Keep per-control details in the private Security record.

Generate the public SBOM with `python3 scripts/release.py project-sbom "$RAW_SBOM" "$PUBLIC_SBOM"`. The reviewer checks the projection and records its SHA-256 as `vulnerability_scan.public_sbom_sha256` alongside the raw scan SBOM digest. The reviewer verifies the build run against the protected builder receipts and records its numeric ID as `build_run_id` in signed acceptance. GitHub verifies the run's commit and job outcomes. The private receipts bind the run evidence to the exact candidate. The signed `release.json` includes the public acceptance summary.

```bash
python3 scripts/release.py prepare-keyless "$CANDIDATE" "$APPROVAL" "$APPROVAL_SIGNATURE" "$RELEASE_DIR" \
  --reviewer "$REVIEWER_FPR" --gpg-home "$GPG_HOME"
GOLDEN_APPLY=publish python3 scripts/release.py stage-keyless "$RELEASE_DIR"
MANIFEST_SHA256=$(sha256sum "$RELEASE_DIR/SHA256SUMS" | cut -d ' ' -f 1)
gh workflow run sign-golden-image.yml --repo zsoftly/zs-golden-images --ref main \
  -f release_tag="$RELEASE_TAG" -f manifest_sha256="$MANIFEST_SHA256"
```

Use the tag printed by `stage-keyless` for `RELEASE_TAG`. The independent Security reviewer compares the run's artifact and manifest hashes with the private acceptance record. They enter `manifest-sha256:<digest>` as the GitHub environment approval comment, with the exact SHA-256 from the run summary. After the signing job succeeds, download and verify the bundle before publishing.

```bash
gh release download "$RELEASE_TAG" --repo zsoftly/zs-golden-images \
  --pattern SHA256SUMS.sigstore.json --dir "$RELEASE_DIR"
python3 scripts/release.py verify-keyless "$RELEASE_DIR"
GOLDEN_APPLY=publish python3 scripts/release.py publish-keyless "$RELEASE_DIR"
```

`verify-keyless` requires Cosign in `PATH` and validates the fixed GitHub Actions certificate issuer and workflow identity. `inspect-keyless-github` and `sign-keyless-github` are workflow-only commands.

After download, verify the checksum-manifest signature before trusting any asset:

```bash
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/zsoftly/zs-golden-images/.github/workflows/sign-golden-image.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c SHA256SUMS
```

Each release tag includes the OS, target, and version. Apply the same verification to a retained release before rollback provisioning. Legacy GPG verification remains limited to releases that were originally signed with the legacy mechanism.
