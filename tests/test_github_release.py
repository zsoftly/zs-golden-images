"""Exercise GitHub publishing against an offline release API fixture."""

import argparse
import io
import os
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

    def test_signing_approval_binds_separate_reviewer_and_exact_manifest(self):
        manifest_sha256 = "b" * 64
        endpoint = "environments/golden-image-release"
        record = {
            "state": "approved",
            "comment": f"manifest-sha256:{manifest_sha256}",
            "user": {"id": 42},
            "environments": [{"id": 15}],
        }
        responses = {
            endpoint: {
                "id": 15,
                "deployment_branch_policy": {"custom_branch_policies": True},
                "protection_rules": [
                    {
                        "type": "required_reviewers",
                        "prevent_self_review": True,
                        "reviewers": [{"type": "User", "reviewer": {"id": 42}}],
                    }
                ],
            },
            f"{endpoint}/deployment-branch-policies": {
                "total_count": 1,
                "branch_policies": [{"name": "main", "type": "branch"}],
            },
            "actions/runs/100/approvals": [record],
        }
        with (
            patch.dict(os.environ, {"GITHUB_ACTOR_ID": "60", "GITHUB_RUN_ID": "100"}),
            patch.object(release, "github_api", side_effect=responses.__getitem__),
        ):
            release.verify_environment_approval(manifest_sha256)
            with self.assertRaisesRegex(ValueError, "exact manifest"):
                release.verify_environment_approval("c" * 64)
            with (
                patch.dict(os.environ, {"GITHUB_ACTOR_ID": "42"}),
                self.assertRaisesRegex(ValueError, "separate configured reviewer"),
            ):
                release.verify_environment_approval(manifest_sha256)
