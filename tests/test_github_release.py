"""Exercise GitHub publishing against an offline release API fixture."""

import argparse
import base64
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from test_release import release


class GitHubReleaseTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        self.commit = "a" * 40
        self.tag = "zs-debian-13-proxmox-kvm-20261123"
        self.artifact = self.tag + ".qcow2"
        self.files = (self.artifact, "release.json", "SHA256SUMS", "SHA256SUMS.asc")
        for name in self.files:
            (self.directory / name).write_text(name)
        self.release_data = {"profile": "debian-13", "target": "proxmox-kvm", "version": "20261123",
                             "source_commit": self.commit, "artifact": {"path": self.artifact},
                             "cis_level_1": release.cis_benchmark("debian-13")}
        self.args = argparse.Namespace(directory=self.directory, signer="B" * 40,
                                       gpg_home=self.directory, publish_draft=False)
        self.remote = None
        self.tag_sha = None
        self.immutable_enabled = True
        self.assets = []
        self.writes = []
        for target, method in (("verify_release", lambda *_: self.release_data),
                               ("github_api", self.api), ("github_list", self.list_remote), ("run", self.run_command)):
            mock = patch.object(release, target, side_effect=method)
            mock.start()
            self.addCleanup(mock.stop)
        environment = patch.dict(os.environ, {"GOLDEN_APPLY": "publish"})
        environment.start()
        self.addCleanup(environment.stop)

    def api(self, endpoint, *flags):
        if endpoint == "immutable-releases":
            return {"enabled": self.immutable_enabled}
        if endpoint == f"commits/{self.commit}":
            return {"sha": self.commit}
        if endpoint == f"git/matching-refs/tags/{self.tag}":
            return [{"ref": f"refs/tags/{self.tag}", "object": {"type": "commit", "sha": self.tag_sha}}] \
                if self.tag_sha else []
        if endpoint == "releases" and flags[:2] == ("-X", "POST"):
            self.assertIn(f"target_commitish={self.commit}", flags)
            self.assertIn(f"tag_name={self.tag}", flags)
            self.assertIn("draft=true", flags)
            self.writes.append("create draft")
            self.remote = {"id": 1, "draft": True, "tag_name": self.tag, "target_commitish": self.commit}
            return self.remote
        if endpoint == "releases/1" and flags[:2] == ("-X", "PATCH"):
            self.assertIn("draft=false", flags)
            self.writes.append("publish draft")
            self.remote["draft"] = False
            self.remote["immutable"] = self.immutable_enabled
            self.tag_sha = self.commit
            return self.remote
        self.fail(f"Unexpected API request: {endpoint} {flags}")

    def list_remote(self, endpoint):
        if endpoint == "releases":
            return [self.remote] if self.remote else []
        self.assertEqual(endpoint, "releases/1/assets")
        return self.assets

    def run_command(self, argv):
        if argv[:2] == ["git", "check-ref-format"]:
            self.assertEqual(argv[2], f"refs/tags/{self.tag}")
            return
        self.assertEqual(argv[:4], ["gh", "release", "upload", self.tag])
        self.assertEqual(argv[-2:], ["--repo", "github.com/zsoftly/zs-golden-images"])
        asset = argv[4]
        self.writes.append(asset.name)
        self.assets.append({"name": asset.name, "state": "uploaded", "size": asset.stat().st_size,
                            "digest": f"sha256:{release.digest(asset)}"})

    def publish(self):
        with redirect_stdout(io.StringIO()):
            release.publish_github(self.args)

    def authorization_fixture(self):
        home = self.directory / "authorization-gnupg"
        home.mkdir(mode=0o700)

        def gpg(*arguments):
            return subprocess.run(
                ["gpg", "--batch", "--homedir", str(home), *arguments],
                check=True,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ).stdout

        gpg(
            "--pinentry-mode", "loopback", "--passphrase", "",
            "--quick-generate-key", "Fixture Release Authorization",
            "ed25519", "sign", "1d",
        )
        listing = [
            line.split(":")
            for line in gpg("--with-colons", "--list-secret-keys").splitlines()
        ]
        fingerprint = next(
            listing[index + 1][9]
            for index, fields in enumerate(listing)
            if fields[0] == "sec"
        )
        gpg(
            "--pinentry-mode", "loopback", "--passphrase", "",
            "--quick-add-key", fingerprint, "ed25519", "sign", "1d",
        )
        listing = [
            line.split(":")
            for line in gpg("--with-colons", "--list-secret-keys").splitlines()
        ]
        subkey_fingerprint = next(
            listing[index + 1][9]
            for index, fields in enumerate(listing)
            if fields[0] == "ssb"
        )
        public_key = gpg("--armor", "--export", fingerprint)
        approval = b"b" * 64 + b"\n"
        approval_path = self.directory / "fixture.sha256"
        signature_path = self.directory / "fixture.sha256.asc"
        approval_path.write_bytes(approval)
        gpg(
            "--armor", "--detach-sign", "--output", str(signature_path),
            str(approval_path),
        )
        return (
            fingerprint,
            subkey_fingerprint,
            public_key,
            approval,
            signature_path.read_bytes(),
        )

    def real_run(self, argv):
        return subprocess.run(
            [str(item) for item in argv],
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout

    def test_legacy_github_publication_is_retired(self):
        with self.assertRaisesRegex(ValueError, "Legacy GPG GitHub publication"):
            self.publish()

    def test_keyless_publication_refuses_historical_cis_metadata(self):
        legacy = {
            "profile": "debian-13",
            "target": "proxmox-kvm",
            "version": "20261123",
            "source_commit": self.commit,
            "cis_level_1": release.cis_benchmark("debian-13"),
        }
        with (
            patch.dict(os.environ, {"GOLDEN_APPLY": "publish"}),
            patch.object(release, "verify_keyless_release", return_value=(legacy, {})),
            self.assertRaisesRegex(ValueError, "verification-only"),
        ):
            release.publish_keyless(argparse.Namespace(directory=self.directory))

    def test_keyless_staging_refuses_historical_cis_metadata(self):
        legacy = {
            "profile": "debian-13",
            "target": "proxmox-kvm",
            "version": "20261123",
            "source_commit": self.commit,
            "cis_level_1": release.cis_benchmark("debian-13"),
        }
        with (
            patch.dict(os.environ, {"GOLDEN_APPLY": "publish"}),
            patch.object(release, "verify_keyless_unsigned", return_value=(legacy, {})),
            self.assertRaisesRegex(ValueError, "ZSoftly baseline evidence"),
        ):
            release.stage_keyless(argparse.Namespace(directory=self.directory))

    def test_keyless_signing_requires_protected_main_workflow_oidc_context(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            self.assertRaisesRegex(ValueError, "protected main"),
        ):
            release.github_workflow_context()
        environment = {
            "GITHUB_ACTIONS": "true",
            "GITHUB_REPOSITORY": release.GITHUB_REPOSITORY,
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": "zsoftly/zs-golden-images/.github/workflows/"
            "sign-golden-image.yml@refs/heads/main",
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.actions.githubusercontent.com",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fixture",
        }
        with patch.dict(os.environ, environment, clear=True):
            release.github_workflow_context()

    @unittest.skipUnless(shutil.which("gpg"), "gpg is required for authorization fixtures")
    def test_release_authorization_requires_the_pinned_primary_key(self):
        fingerprint, subkey_fingerprint, public_key, approval, signature = (
            self.authorization_fixture()
        )
        with patch.object(release, "run", side_effect=self.real_run):
            release.verify_release_authorization(
                approval, signature, fingerprint, public_key
            )
            with self.assertRaisesRegex(ValueError, "trusted fingerprint"):
                release.verify_release_authorization(
                    approval, signature, "A" * 40, public_key
                )
            with self.assertRaisesRegex(ValueError, "trusted fingerprint"):
                release.verify_release_authorization(
                    approval, signature, subkey_fingerprint, public_key
                )
            with self.assertRaisesRegex(ValueError, "ASCII-armored"):
                release.verify_release_authorization(
                    approval, b"changed", fingerprint, public_key
                )

    @unittest.skipUnless(shutil.which("gpg"), "gpg is required for authorization fixtures")
    def test_configured_authorization_key_rejects_a_mismatched_fingerprint(self):
        fingerprint, _, public_key, approval, signature = self.authorization_fixture()
        key_path = self.directory / "security-authorization.asc"
        key_path.write_text(public_key)
        with (
            patch.object(release, "SECURITY_AUTHORIZATION_KEY", key_path),
            patch.object(release, "SECURITY_AUTHORIZATION_FINGERPRINT", fingerprint),
            patch.object(release, "run", side_effect=self.real_run),
        ):
            trusted_fingerprint, configured_key = (
                release.configured_release_authorization_trust()
            )
            release.verify_release_authorization(
                approval, signature, trusted_fingerprint, configured_key
            )
            with patch.object(release, "SECURITY_AUTHORIZATION_FINGERPRINT", "B" * 40):
                with self.assertRaisesRegex(ValueError, "trusted fingerprint"):
                    release.verify_release_authorization(
                        approval, signature,
                        *release.configured_release_authorization_trust(),
                    )

    def test_candidate_run_requires_each_stage_at_reviewed_commit(self):
        endpoint = "actions/runs/49610113805"
        response = {
            "conclusion": "success",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_repository": {"full_name": release.GITHUB_REPOSITORY},
            "head_sha": self.commit,
            "path": ".github/workflows/build-candidate.yml",
        }
        jobs = {
            "total_count": 5,
            "jobs": [
                {"name": name, "conclusion": "success"}
                for name in (
                    "Preflight",
                    "Build",
                    "Inspect",
                    "Smoke",
                    "Candidate outcome",
                )
            ],
        }
        responses = {endpoint: response, f"{endpoint}/jobs?per_page=100": jobs}
        provenance = {"build_run_id": 49610113805}
        with patch.object(release, "github_api", side_effect=responses.__getitem__):
            release.candidate_run(provenance, self.commit)
            jobs["jobs"][3]["conclusion"] = "skipped"
            with self.assertRaisesRegex(ValueError, "every required stage"):
                release.candidate_run(provenance, self.commit)

    def test_release_approval_binds_authorized_merge_and_exact_manifest(self):
        manifest_sha256 = "b" * 64
        approval_pr = 42
        merge_commit = "c" * 40
        signing_commit = "d" * 40
        path = release.release_approval_path(self.tag)
        signature_path = release.release_approval_signature_path(self.tag)
        approval = {
            "state": "closed",
            "merged": True,
            "base": {"ref": "main", "repo": {"full_name": release.GITHUB_REPOSITORY}},
            "merged_by": {"id": release.GITHUB_RELEASE_APPROVER_ID},
            "merge_commit_sha": merge_commit,
            "changed_files": 2,
        }
        contents = base64.b64encode(f"{manifest_sha256}\n".encode()).decode()
        signature = base64.b64encode(b"fixture signature").decode()
        responses = {
            f"pulls/{approval_pr}": approval,
            f"contents/{path}?ref={merge_commit}": {
                "type": "file", "encoding": "base64", "content": contents,
            },
            f"contents/{path}?ref={signing_commit}": {
                "type": "file", "encoding": "base64", "content": contents,
            },
            f"contents/{signature_path}?ref={merge_commit}": {
                "type": "file", "encoding": "base64", "content": signature,
            },
            f"contents/{signature_path}?ref={signing_commit}": {
                "type": "file", "encoding": "base64", "content": signature,
            },
            f"compare/{merge_commit}...{signing_commit}": {
                "status": "ahead", "merge_base_commit": {"sha": merge_commit},
            },
        }

        def api(endpoint, *flags):
            return responses[endpoint]

        with (
            patch.object(release, "github_api", side_effect=api),
            patch.object(
                release,
                "github_list",
                return_value=[
                    {"filename": path, "status": "added"},
                    {"filename": signature_path, "status": "added"},
                ],
            ),
            patch.object(release, "verify_release_authorization"),
        ):
            release.verify_release_approval(
                self.tag, manifest_sha256, approval_pr, signing_commit, "A" * 40, "key"
            )
            approval["merged_by"] = {"id": 1}
            with self.assertRaisesRegex(ValueError, "authorized administrator"):
                release.verify_release_approval(
                    self.tag, manifest_sha256, approval_pr, signing_commit, "A" * 40, "key"
                )
            approval["merged_by"] = {"id": release.GITHUB_RELEASE_APPROVER_ID}
            approval["base"]["ref"] = "release"
            with self.assertRaisesRegex(ValueError, "authorized administrator"):
                release.verify_release_approval(
                    self.tag, manifest_sha256, approval_pr, signing_commit, "A" * 40, "key"
                )
            approval["base"]["ref"] = "main"
            approval["merged"] = False
            with self.assertRaisesRegex(ValueError, "authorized administrator"):
                release.verify_release_approval(
                    self.tag, manifest_sha256, approval_pr, signing_commit, "A" * 40, "key"
                )
            approval["merged"] = True
            with self.assertRaisesRegex(ValueError, "exact manifest"):
                release.verify_release_approval(
                    self.tag, "e" * 64, approval_pr, signing_commit, "A" * 40, "key"
                )
            responses[f"compare/{merge_commit}...{signing_commit}"] = {
                "status": "behind", "merge_base_commit": {"sha": merge_commit},
            }
            with self.assertRaisesRegex(ValueError, "ancestor"):
                release.verify_release_approval(
                    self.tag, manifest_sha256, approval_pr, signing_commit, "A" * 40, "key"
                )
            responses[f"compare/{merge_commit}...{signing_commit}"] = {
                "status": "ahead", "merge_base_commit": {"sha": merge_commit},
            }
            responses[f"contents/{path}?ref={signing_commit}"]["content"] = (
                base64.b64encode(b"e" * 64 + b"\n").decode()
            )
            with self.assertRaisesRegex(ValueError, "exact manifest"):
                release.verify_release_approval(
                    self.tag, manifest_sha256, approval_pr, signing_commit, "A" * 40, "key"
                )
            responses[f"contents/{path}?ref={signing_commit}"]["content"] = contents
            responses[f"contents/{signature_path}?ref={signing_commit}"]["content"] = (
                base64.b64encode(b"changed signature").decode()
            )
            with self.assertRaisesRegex(ValueError, "exact manifest"):
                release.verify_release_approval(
                    self.tag, manifest_sha256, approval_pr, signing_commit, "A" * 40, "key"
                )
            responses[f"contents/{signature_path}?ref={signing_commit}"]["content"] = signature
            with (
                patch.object(
                    release,
                    "github_list",
                    return_value=[{"filename": path, "status": "added"}],
                ),
                self.assertRaisesRegex(ValueError, "manifest record and signature"),
            ):
                release.verify_release_approval(
                    self.tag, manifest_sha256, approval_pr, signing_commit, "A" * 40, "key"
                )

    def test_release_approval_rejects_extra_or_changed_files(self):
        manifest_sha256 = "b" * 64
        approval_pr = 42
        merge_commit = "c" * 40
        signing_commit = "d" * 40
        path = release.release_approval_path(self.tag)
        signature_path = release.release_approval_signature_path(self.tag)
        approval = {
            "state": "closed",
            "merged": True,
            "base": {"ref": "main", "repo": {"full_name": release.GITHUB_REPOSITORY}},
            "merged_by": {"id": release.GITHUB_RELEASE_APPROVER_ID},
            "merge_commit_sha": merge_commit,
            "changed_files": 2,
        }

        def api(endpoint, *flags):
            return approval

        with (
            patch.object(release, "github_api", side_effect=api),
            patch.object(
                release,
                "github_list",
                return_value=[
                    {"filename": path, "status": "modified"},
                    {"filename": signature_path, "status": "added"},
                ],
            ),
            self.assertRaisesRegex(ValueError, "add only its manifest record"),
        ):
            release.verify_release_approval(
                self.tag, manifest_sha256, approval_pr, signing_commit, "A" * 40, "key"
            )

    def test_signing_environment_allows_only_main(self):
        endpoint = "environments/golden-image-release"
        responses = {
            endpoint: {"deployment_branch_policy": {"custom_branch_policies": True}},
            f"{endpoint}/deployment-branch-policies": {
                "total_count": 1,
                "branch_policies": [{"name": "main", "type": "branch"}],
            },
        }
        with patch.object(release, "github_api", side_effect=responses.__getitem__):
            release.verify_release_environment()
            responses[f"{endpoint}/deployment-branch-policies"]["branch_policies"][0][
                "name"
            ] = "release"
            with self.assertRaisesRegex(ValueError, "allow only the main branch"):
                release.verify_release_environment()
            responses[f"{endpoint}/deployment-branch-policies"]["branch_policies"][0][
                "name"
            ] = "main"
            responses[endpoint]["protection_rules"] = [{"type": "required_reviewers"}]
            with self.assertRaisesRegex(ValueError, "must not require GitHub reviewers"):
                release.verify_release_environment()

    def test_protected_main_rejects_a_moved_branch(self):
        signing_commit = "d" * 40
        branch = {"protected": True, "commit": {"sha": signing_commit}}
        with patch.object(release, "github_api", return_value=branch):
            self.assertEqual(release.protected_main_commit(signing_commit), signing_commit)
            branch["commit"]["sha"] = "e" * 40
            with self.assertRaisesRegex(ValueError, "changed after"):
                release.protected_main_commit(signing_commit)

    def test_authorization_key_must_match_the_protected_signing_commit(self):
        signing_commit = "d" * 40
        with (
            patch.object(release, "snapshot", return_value=b"local key"),
            patch.object(release, "github_file", return_value=b"current key"),
            self.assertRaisesRegex(ValueError, "differs from the protected"),
        ):
            release.verify_authorization_key_at_commit(signing_commit)

    def test_inspection_checks_environment_before_reading_the_draft(self):
        args = argparse.Namespace(
            tag=self.tag,
            manifest_sha256="b" * 64,
            approval_pr=42,
        )
        with (
            patch.object(release, "protected_main_commit", return_value="d" * 40),
            patch.object(release, "verify_release_approval"),
            patch.object(
                release,
                "verify_release_environment",
                side_effect=ValueError("stale reviewer rule"),
            ),
            patch.object(release, "github_list") as github_list,
            self.assertRaisesRegex(ValueError, "stale reviewer rule"),
        ):
            release.inspect_keyless_github(args)
        github_list.assert_not_called()

    def test_publication_rechecks_approval_before_any_mutation(self):
        signing_commit = "d" * 40
        approved = {
            **self.release_data,
            "hardening_baseline": {"name": "zsoftly-hardened", "version": "v1"},
        }
        args = argparse.Namespace(directory=self.directory, approval_pr=42)
        with (
            patch.object(release, "verify_keyless_release", return_value=(approved, {})),
            patch.object(
                release,
                "hardening_baseline",
                return_value=approved["hardening_baseline"],
            ),
            patch.object(release, "protected_main_commit", return_value=signing_commit),
            patch.object(release, "verify_release_environment"),
            patch.object(
                release,
                "configured_release_authorization_trust",
                return_value=("A" * 40, "key"),
            ),
            patch.object(release, "verify_authorization_key_at_commit"),
            patch.object(
                release,
                "verify_release_approval",
                side_effect=ValueError("approval changed"),
            ) as verify_approval,
            self.assertRaisesRegex(ValueError, "approval changed"),
        ):
            release.publish_keyless(args)
        verify_approval.assert_called_once_with(
            self.tag,
            release.digest(self.directory / "SHA256SUMS"),
            42,
            signing_commit,
            "A" * 40,
            "key",
        )
        self.assertEqual(self.writes, [])
