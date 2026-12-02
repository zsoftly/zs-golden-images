# Golden image operating authority

The maintainer has standing authority to deliver verified golden images. Carry routine work through testing and public GitHub release.

- Make routine engineering decisions. Open, review, and merge pull requests after required checks pass.
- Update the dedicated YOW builder and dispatch candidate workflows.
- Build, boot-test, harden, and run CIS scans on isolated candidates. Fix failures and rebuild as needed.
- Clean up your own obsolete worktrees, caches, temporary disks, and build artifacts.
- Publish verified, versioned GitHub releases with checksums, sanitized test evidence, and documentation.

For each build, use a root-owned approval record tied to the exact reviewed source commit, version, and protected inputs. Preserve runner isolation, fixed dispatcher arguments, and protected checkouts.

For each release, obtain a digest-bound acceptance approval from an independently trusted reviewer and have an independently trusted release signer sign the bundle. Verify the required boot and platform evidence, complete applicable CIS Level 1 coverage, signatures, checksums, and release-tool checks before publication.

Ask for approval before changing production infrastructure or templates, incurring additional costs, performing destructive operations that affect existing systems, or making a major architectural or security decision. Follow the infrastructure process for object-storage publication and retention.

Keep credentials, private site configuration, raw audit evidence, private host details, and signing material outside the public repository.
