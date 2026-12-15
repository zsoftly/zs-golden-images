"""Offline release safety tests. No image builders or network calls are used."""

import argparse
import datetime
import importlib.util
import io
import json
import shutil
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("release", Path(__file__).parents[1] / "scripts/release.py")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        self.artifact = self.root / "rootfs.tar.xz"
        self.archive()
        self.candidate = self.root / "candidate.json"
        self.data = {"schema_version": 1, "profile": "debian-13", "target": "proxmox-lxc",
                     "version": "20261115-1", "source_commit": "a" * 40,
                     "artifact": {"path": str(self.artifact), "sha256": release.digest(self.artifact)},
                     "inputs": {"snapshot": "fixture"}}
        self.write(self.candidate, self.data)
        self.evidence = self.root / "evidence.json"
        inventory = self.root / "inventory.json"
        proof = self.root / "verified.txt"
        benchmark = release.cis_benchmark(self.data["profile"])
        self.write(inventory, {"benchmark": benchmark, "control_ids": ["fixture-control"]})
        proof.write_text("Synthetic supporting evidence")
        self.bound_cis_evidence = [{"path": path.name, "sha256": release.digest(path)}
                                   for path in (inventory, proof)]
        self.cis_report = {"coverage": "complete", "raw_provenance": "verified", "promotion_allowed": True,
                           "benchmark": benchmark, "target": self.data["target"],
                           "artifact_sha256": self.data["artifact"]["sha256"],
                           "control_inventory_sha256": release.digest(inventory),
                           "controls": {"fixture-control": {"status": "passed", "evidence_sha256": release.digest(proof)}}}
        self.write(self.evidence, self.cis_report)
        evidence_hash = release.digest(self.evidence)
        today = datetime.datetime.now(datetime.timezone.utc).date()
        self.accepted = {
            "schema_version": 1,
            "candidate_sha256": release.digest(self.candidate),
            "artifact_sha256": release.digest(self.artifact),
            "expires": str(today),
            "build_run_id": 123,
            "evidence": [
                {"path": "evidence.json", "sha256": evidence_hash},
                *self.bound_cis_evidence,
            ],
            "checks": {
                name: {"status": "passed", "evidence": [evidence_hash]}
                for name in release.COMMON_CHECKS | release.TARGET_CHECKS["proxmox-lxc"]
            },
            "vulnerability_scan": {
                "tool": "fixture",
                "version": "1",
                "database_sha256": "b" * 64,
                "database_updated": str(today),
                "report_sha256": evidence_hash,
                "sbom_sha256": evidence_hash,
                "fixable_critical": 0,
                "fixable_high": 0,
                "public_sbom_sha256": "c" * 64,
                "critical": 0,
                "high": 0,
                "residual_findings": [],
            },
        }
        self.approval = self.root / "approval.json"
        self.write(self.approval, self.accepted)
        self.signature = self.root / "approval.asc"
        self.signature.write_text("fixture")
        self.fingerprint = "A" * 40

    def write(self, path, value):
        path.write_text(json.dumps(value))

    def archive(self, extra=None, omit=()):
        root = tarfile.TarInfo(".")
        root.type = tarfile.DIRTYPE
        root.mode = 0o755
        contents = {".": root, "etc/os-release": b"ID=debian\nVERSION_ID=13\n", "etc/machine-id": b"",
                    "etc/golden-image.json": b"{}", "etc/resolv.conf": b""}
        contents.update(extra or {})
        for name in omit:
            del contents[name]
        with tarfile.open(self.artifact, "w:xz") as archive:
            for name, value in contents.items():
                member = tarfile.TarInfo(name)
                if isinstance(value, tarfile.TarInfo):
                    archive.addfile(value)
                else:
                    member.size = len(value)
                    archive.addfile(member, io.BytesIO(value))

    def replace_evidence(self, value, name="evidence.json", text=False):
        self.evidence = self.root / name
        if text:
            self.evidence.write_text(value)
        else:
            self.write(self.evidence, value)
        evidence_hash = release.digest(self.evidence)
        self.accepted["evidence"] = [{"path": name, "sha256": evidence_hash}, *self.bound_cis_evidence]
        for check in self.accepted["checks"].values():
            check["evidence"] = [evidence_hash]
        self.accepted["vulnerability_scan"]["report_sha256"] = evidence_hash
        self.accepted["vulnerability_scan"]["sbom_sha256"] = evidence_hash
        self.write(self.approval, self.accepted)

    def use_baseline_approval(self):
        proof = self.root / "baseline-proof.txt"
        proof.write_text("Synthetic baseline supporting evidence")
        proof_hash = release.digest(proof)
        controls = release.baseline_controls(self.data["target"])
        report = {
            "schema_version": 1,
            "hardening_baseline": release.hardening_baseline(),
            "coverage": "complete",
            "raw_provenance": "verified",
            "promotion_allowed": True,
            "target": self.data["target"],
            "artifact_sha256": self.data["artifact"]["sha256"],
            "controls": {
                control_id: {
                    "scanner_check": control["scanner_check"],
                    "disposition": "passed",
                    "evidence_sha256": proof_hash,
                }
                for control_id, control in controls.items()
            },
        }
        coverage = self.root / "baseline-coverage.json"
        self.write(coverage, report)
        coverage_hash = release.digest(coverage)
        scanner_report = self.root / "scanner-report.json"
        self.write(scanner_report, {"Results": []})
        scanner_hash = release.digest(scanner_report)
        self.accepted["schema_version"] = 2
        self.accepted["hardening_baseline"] = release.hardening_baseline()
        self.accepted["evidence"].extend(
            [
                {"path": coverage.name, "sha256": coverage_hash},
                {"path": proof.name, "sha256": proof_hash},
                {"path": scanner_report.name, "sha256": scanner_hash},
            ]
        )
        self.accepted["checks"] = {
            name: {
                "status": "passed",
                "evidence": [self.accepted["evidence"][0]["sha256"]],
            }
            for name in release.BASELINE_COMMON_CHECKS
            | release.TARGET_CHECKS[self.data["target"]]
        }
        self.accepted["checks"]["zsoftly_baseline_coverage"] = {
            "status": "passed",
            "evidence": [coverage_hash],
        }
        self.accepted["checks"]["vulnerability_scan"] = {
            "status": "passed",
            "evidence": [scanner_hash],
        }
        self.accepted["vulnerability_scan"]["report_sha256"] = scanner_hash

    def check(self):
        with patch.object(release, "verify_signature"):
            return release.approval(self.candidate, self.approval, self.signature,
                                    self.fingerprint, self.root)

    def test_approval_checks_bound_evidence(self):
        self.assertEqual(self.check()[0]["target"], "proxmox-lxc")

    def test_candidate_changed_after_approval(self):
        self.data["version"] = "20261115-2"
        self.write(self.candidate, self.data)
        with self.assertRaisesRegex(ValueError, "another candidate"):
            self.check()

    def test_artifact_tamper(self):
        self.artifact.write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.check()

    def test_evidence_tamper(self):
        self.evidence.write_text("changed")
        with self.assertRaisesRegex(ValueError, "evidence checksum"):
            self.check()

    def test_missing_live_check(self):
        del self.accepted["checks"]["reboot"]
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "acceptance checks"):
            self.check()

    def test_failed_check(self):
        self.accepted["checks"]["rollback"]["status"] = "failed"
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.check()

    def test_incomplete_audit_is_rejected(self):
        self.write(self.evidence, {"coverage": "incomplete", "promotion_allowed": False})
        new_hash = release.digest(self.evidence)
        self.accepted["evidence"][0]["sha256"] = new_hash
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            self.check()

    def test_renamed_incomplete_json_is_rejected_for_any_check(self):
        report = self.root / "boot-evidence.txt"
        self.write(report, {"coverage": "incomplete", "promotion_allowed": False})
        report_hash = release.digest(report)
        self.accepted["evidence"].append({"path": report.name, "sha256": report_hash})
        self.accepted["checks"]["boot"]["evidence"] = [report_hash]
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            self.check()

    def test_text_audit_cannot_satisfy_cis_coverage(self):
        self.replace_evidence("Reviewer attests to complete CIS coverage.\n", "report.txt", text=True)
        with self.assertRaisesRegex(ValueError, "CIS coverage"):
            self.check()

    def test_blocked_text_audit_is_rejected_for_any_check(self):
        report = self.root / "boot-evidence.txt"
        report.write_text("Requested audit: fixture\nCoverage: incomplete. Promotion: BLOCKED.\n")
        report_hash = release.digest(report)
        self.accepted["evidence"].append({"path": report.name, "sha256": report_hash})
        self.accepted["checks"]["boot"]["evidence"] = [report_hash]
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            self.check()

    def test_cis_coverage_requires_explicit_complete_verified_acceptance(self):
        complete = {"coverage": "complete", "raw_provenance": "verified", "promotion_allowed": True}
        for field in complete:
            with self.subTest(missing=field):
                report = complete.copy()
                del report[field]
                self.replace_evidence(report)
                with self.assertRaisesRegex(ValueError, "CIS coverage"):
                    self.check()

    def test_complete_cis_json_is_accepted_without_json_extension(self):
        self.replace_evidence(self.cis_report, "reviewed-coverage.txt")
        self.assertEqual(self.check()[0]["target"], "proxmox-lxc")

    def test_rejects_cis_report_for_wrong_image_or_benchmark(self):
        for changes in ({"artifact_sha256": "b" * 64}, {"target": "proxmox-kvm"},
                        {"benchmark": {**self.cis_report["benchmark"], "version": "0.1.0"}},
                        {"benchmark": {**self.cis_report["benchmark"], "level": 2}}):
            with self.subTest(changes=changes):
                self.replace_evidence({**self.cis_report, **changes})
                with self.assertRaisesRegex(ValueError, "pinned benchmark, target and image digest"):
                    self.check()

    def test_requires_result_and_supporting_evidence_for_every_control(self):
        for controls, reason in (({}, "every reviewed control"),
                                 ({"fixture-control": {"status": "failed"}}, "must pass"),
                                 ({"fixture-control": {"status": "passed", "evidence_sha256": "f" * 64}},
                                  "missing bound supporting evidence"),
                                 ({"fixture-control": {"status": "host_inherited",
                                                       "evidence_sha256": self.bound_cis_evidence[1]["sha256"]}},
                                  "requires a rationale")):
            with self.subTest(controls=controls):
                self.replace_evidence({**self.cis_report, "controls": controls})
                with self.assertRaisesRegex(ValueError, reason):
                    self.check()

    def test_duplicate_keys_in_renamed_evidence_are_rejected(self):
        self.replace_evidence('{"coverage":"incomplete","coverage":"complete"}',
                              "report.txt", text=True)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.check()

    def test_stale_scanner_database(self):
        self.accepted["vulnerability_scan"]["database_updated"] = "2020-01-01"
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "seven days"):
            self.check()

    def test_high_vulnerabilities_block(self):
        self.accepted["vulnerability_scan"]["fixable_high"] = 1
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "fixable critical and high"):
            self.check()

    def test_unregistered_high_finding_is_rejected(self):
        self.accepted["vulnerability_scan"]["high"] = 1
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "Residual register"):
            self.check()

    def test_vendor_minor_residual_is_registered_without_acceptance(self):
        today = self.accepted["vulnerability_scan"]["database_updated"]
        self.accepted["vulnerability_scan"].update(critical=0, high=1, residual_findings=[{
            "cve": "CVE-2026-60002", "package": "openssh-client", "severity": "high",
            "vendor_status": "no-dsa", "vendor_severity": "minor", "fix_available": False,
            "actively_exploited": False, "justification": "Debian trixie has no DSA and rates this minor.",
            "mitigation": "The defect is client-side and only triggers if a server changes its host key during rekey.",
            "review_date": today, "expires": "2027-03-06"}])
        self.write(self.approval, self.accepted)
        self.assertEqual(self.check()[0]["target"], "proxmox-lxc")

    def test_vendor_high_residual_requires_explicit_acceptance(self):
        today = self.accepted["vulnerability_scan"]["database_updated"]
        self.accepted["vulnerability_scan"].update(
            critical=0,
            high=1,
            residual_findings=[
                {
                    "cve": "CVE-2026-60003",
                    "package": "openssh-client",
                    "severity": "high",
                    "vendor_status": "vulnerable",
                    "vendor_severity": "high",
                    "fix_available": False,
                    "actively_exploited": False,
                    "justification": "Fixture residual finding.",
                    "mitigation": "Fixture mitigation.",
                    "review_date": today,
                    "expires": "2027-03-06",
                }
            ],
        )
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "explicit approval"):
            self.check()

    def test_approval_uses_pinned_candidate_and_evidence_snapshots(self):
        original_snapshot = release.snapshot

        def race(path):
            contents = original_snapshot(path)
            if Path(path).name == "candidate.json":
                self.candidate.write_text('{"replaced":true}')
            if Path(path).name == "evidence.json":
                self.evidence.write_text('{"replaced":true}')
            return contents

        with patch.object(release, "snapshot", side_effect=race):
            self.assertEqual(self.check()[0]["target"], "proxmox-lxc")

    def test_approval_uses_the_signed_approval_snapshot(self):
        def mutate_approval(*_):
            self.approval.write_text('{"replaced":true}')

        with patch.object(release, "verify_signature", side_effect=mutate_approval):
            self.assertEqual(self.check()[0]["target"], "proxmox-lxc")

    def test_snapshot_enforces_limit_when_the_file_grows_after_stat(self):
        path = self.root / "growing.json"
        path.write_bytes(b"{}")
        original_fstat = release.os.fstat

        def grow_file(descriptor):
            metadata = original_fstat(descriptor)
            path.write_bytes(b'{"grown":true}')
            return metadata

        with (
            patch.object(release, "MAX_SNAPSHOT_BYTES", 4),
            patch.object(release.os, "fstat", side_effect=grow_file),
            self.assertRaisesRegex(ValueError, "Snapshot exceeds 4 byte limit"),
        ):
            release.snapshot(path)

    def test_unaccepted_vendor_critical_is_rejected(self):
        today = self.accepted["vulnerability_scan"]["database_updated"]
        self.accepted["vulnerability_scan"].update(critical=1, high=0, residual_findings=[{
            "cve": "CVE-2026-102266", "package": "python3-jwt", "severity": "critical",
            "vendor_status": "vulnerable", "vendor_severity": "high", "fix_available": False,
            "actively_exploited": False, "justification": "Trixie is vulnerable and has no security update.",
            "mitigation": "The package remains installed.", "review_date": today, "expires": "2027-03-06"}])
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "explicit approval"):
            self.check()

    def test_expired_approval(self):
        self.accepted["expires"] = "2020-01-01"
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "expired"):
            self.check()

    def test_unsafe_archive(self):
        self.archive({"../../escape": b"bad"})
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            release.inspect_artifact(self.artifact, "proxmox-lxc")

    def test_identity_left_in_archive(self):
        self.archive({"etc/machine-id": b"old-identity"})
        with self.assertRaisesRegex(ValueError, "machine ID"):
            release.inspect_artifact(self.artifact, "proxmox-lxc")

    def test_lxc_archive_root_must_allow_guest_user_traversal(self):
        root = tarfile.TarInfo(".")
        root.type = tarfile.DIRTYPE
        root.mode = 0o700
        self.archive({".": root})
        with self.assertRaisesRegex(ValueError, "root-owned mode 0755"):
            release.inspect_artifact(self.artifact, "proxmox-lxc")

    def test_lxc_archive_requires_explicit_root_permissions(self):
        self.archive(omit=(".",))
        with self.assertRaisesRegex(ValueError, "root directory entry"):
            release.inspect_artifact(self.artifact, "proxmox-lxc")

    def test_inherited_resolver_content_is_rejected(self):
        for name in ("etc/resolv.conf", "etc/resolv.conf.ORIG"):
            with self.subTest(path=name):
                self.archive({name: b"nameserver 192.0.2.53\nsearch builder.example.invalid\n"})
                with self.assertRaisesRegex(ValueError, "resolver"):
                    release.inspect_artifact(self.artifact, "proxmox-lxc")

    def test_resolver_must_be_a_regular_file(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            with self.subTest(type=kind):
                resolver = tarfile.TarInfo("etc/resolv.conf")
                resolver.type = kind
                resolver.linkname = "../run/systemd/resolve/stub-resolv.conf"
                self.archive({"etc/resolv.conf": resolver})
                with self.assertRaisesRegex(ValueError, "resolver"):
                    release.inspect_artifact(self.artifact, "proxmox-lxc")

    def test_missing_neutral_resolver_is_rejected(self):
        self.archive(omit=("etc/resolv.conf",))
        with self.assertRaisesRegex(ValueError, "required"):
            release.inspect_artifact(self.artifact, "proxmox-lxc")

    def test_duplicate_json_keys(self):
        self.candidate.write_text('{"schema_version":1,"schema_version":2}')
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            release.load(self.candidate)

    def test_qcow_external_data_rejected(self):
        with patch.object(release, "run", return_value=json.dumps({"format": "qcow2", "virtual-size": 1,
                     "format-specific": {"data": {"data-file": "/outside"}}})):
            with self.assertRaisesRegex(ValueError, "self-contained"):
                release.inspect_artifact(self.artifact, "cloudstack-kvm")

    def test_output_never_overwrites(self):
        with self.assertRaisesRegex(ValueError, "new absolute"):
            release.new_directory(self.root)

    def test_wrong_signer(self):
        with patch.object(release, "run", return_value="[GNUPG:] VALIDSIG " + "B" * 40 + " 2026 0 0 4 0 1 10 00\n"):
            with self.assertRaisesRegex(ValueError, "trusted fingerprint"):
                release.verify_signature(self.approval, self.signature, self.fingerprint, self.root)

    def test_legacy_release_mutations_are_retired(self):
        with self.assertRaisesRegex(ValueError, "Legacy GPG release preparation"):
            release.prepare(argparse.Namespace())
        with self.assertRaisesRegex(
            ValueError, "Legacy GPG object-storage publication"
        ):
            release.publish(argparse.Namespace())

    def test_prepare_keyless_copies_only_approved_cyclonedx_sbom(self):
        self.use_baseline_approval()
        sbom = self.root / "reviewed-sbom.json"
        self.write(
            sbom,
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [{"type": "library", "name": "zlib", "version": "1.2.13"}],
            },
        )
        self.accepted["evidence"].append(
            {"path": sbom.name, "sha256": release.digest(sbom)}
        )
        self.accepted["vulnerability_scan"]["sbom_sha256"] = release.digest(sbom)
        projected = self.root / "public-sbom.json"
        release.write_public_sbom(sbom, projected)
        self.accepted["vulnerability_scan"]["public_sbom_sha256"] = release.digest(
            projected
        )
        self.accepted["checks"]["vulnerability_scan"]["evidence"].append(
            release.digest(sbom)
        )
        self.write(self.approval, self.accepted)
        args = argparse.Namespace(
            candidate=self.candidate,
            approval=self.approval,
            approval_signature=self.signature,
            reviewer=self.fingerprint,
            gpg_home=self.root,
            output=self.root / "keyless",
        )
        with patch.object(release, "verify_signature"), redirect_stdout(io.StringIO()):
            release.prepare_keyless(args)
        data, provenance = release.verify_keyless_unsigned(args.output)
        self.assertEqual(data["artifact"]["sha256"], release.digest(self.artifact))
        self.assertEqual(provenance["build_run_id"], self.accepted["build_run_id"])
        self.assertEqual(
            release.digest(args.output / "sbom.cdx.json"), release.digest(projected)
        )
        bundle = args.output / release.SIGSTORE_BUNDLE
        bundle.write_text("{}")
        with patch.object(release, "run") as cosign:
            self.assertEqual(
                release.verify_keyless_release(args.output), (data, provenance)
            )
            cosign.assert_called_once_with(
                [
                    "cosign",
                    "verify-blob",
                    args.output / "SHA256SUMS",
                    "--bundle",
                    bundle,
                    "--certificate-identity",
                    release.SIGSTORE_IDENTITY,
                    "--certificate-oidc-issuer",
                    release.SIGSTORE_ISSUER,
                ]
            )

    def test_public_sbom_projection_is_deterministic_and_strips_private_fields(self):
        source = self.root / "source-sbom.json"
        self.write(
            source,
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "serialNumber": "private",
                "metadata": {
                    "timestamp": "2026-12-15T00:00:00Z",
                    "component": {"name": "/build/private"},
                },
                "components": [
                    {
                        "type": "library",
                        "name": "zlib",
                        "version": "1.2.13",
                        "purl": "pkg:deb/debian/zlib@1.2.13",
                        "properties": [{"value": "/private"}],
                    },
                    {"type": "library", "name": "aide", "version": "0.19"},
                ],
            },
        )
        first = self.root / "public-one.json"
        second = self.root / "public-two.json"
        release.write_public_sbom(source, first)
        release.write_public_sbom(source, second)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(
            release.load(first),
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [
                    {"name": "aide", "type": "library", "version": "0.19"},
                    {
                        "name": "zlib",
                        "purl": "pkg:deb/debian/zlib@1.2.13",
                        "type": "library",
                        "version": "1.2.13",
                    },
                ],
            },
        )

    def test_prepare_keyless_rejects_unapproved_public_sbom_digest(self):
        self.use_baseline_approval()
        sbom = self.root / "reviewed-sbom.json"
        self.write(
            sbom,
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [{"type": "library", "name": "zlib", "version": "1.2.13"}],
            },
        )
        self.accepted["evidence"].append(
            {"path": sbom.name, "sha256": release.digest(sbom)}
        )
        self.accepted["vulnerability_scan"].update(
            sbom_sha256=release.digest(sbom), public_sbom_sha256="d" * 64
        )
        self.accepted["checks"]["vulnerability_scan"]["evidence"].append(
            release.digest(sbom)
        )
        self.write(self.approval, self.accepted)
        args = argparse.Namespace(
            candidate=self.candidate,
            approval=self.approval,
            approval_signature=self.signature,
            reviewer=self.fingerprint,
            gpg_home=self.root,
            output=self.root / "wrong-public-sbom",
        )
        with (
            patch.object(release, "verify_signature"),
            self.assertRaisesRegex(ValueError, "Public SBOM checksum"),
        ):
            release.prepare_keyless(args)

    def test_baseline_approval_requires_the_pinned_inventory_and_every_control(self):
        self.use_baseline_approval()
        self.accepted["hardening_baseline"]["inventory_sha256"] = "f" * 64
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "repository-pinned"):
            self.check()

        self.accepted["hardening_baseline"] = release.hardening_baseline()
        coverage = self.root / "baseline-coverage.json"
        report = release.load(coverage)
        del report["controls"][next(iter(report["controls"]))]
        self.write(coverage, report)
        coverage_hash = release.digest(coverage)
        next(
            item for item in self.accepted["evidence"] if item["path"] == coverage.name
        )["sha256"] = coverage_hash
        self.accepted["checks"]["zsoftly_baseline_coverage"]["evidence"] = [
            coverage_hash
        ]
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(ValueError, "every applicable control"):
            self.check()

    def test_baseline_rejects_host_inherited_and_covers_lxc_controls(self):
        self.use_baseline_approval()
        coverage = self.root / "baseline-coverage.json"
        report = release.load(coverage)
        controls = release.baseline_controls(self.data["target"])
        self.assertIn("ZS-GI-JOURNAL-001", controls)
        self.assertIn("ZS-GI-SERVICES-001", controls)
        proof_hash = next(iter(report["controls"].values()))["evidence_sha256"]
        reports = {
            release.digest(coverage): report,
            proof_hash: None,
        }
        for control_id, disposition in (
            ("ZS-GI-JOURNAL-001", "manual_verified"),
            ("ZS-GI-SERVICES-001", "not_applicable"),
        ):
            with self.subTest(control_id=control_id, disposition=disposition):
                changed = json.loads(json.dumps(report))
                changed["controls"][control_id].update(
                    disposition=disposition,
                    rationale="Fixture-reviewed guest disposition.",
                )
                release.verify_baseline_coverage(
                    self.data,
                    self.accepted,
                    self.accepted["checks"],
                    {**reports, release.digest(coverage): changed},
                )
        changed = json.loads(json.dumps(report))
        changed["controls"]["ZS-GI-JOURNAL-001"].update(
            disposition="host_inherited", rationale="Fixture rationale."
        )
        with self.assertRaisesRegex(ValueError, "invalid disposition"):
            release.verify_baseline_coverage(
                self.data,
                self.accepted,
                self.accepted["checks"],
                {**reports, release.digest(coverage): changed},
            )

    def test_baseline_covers_configured_hardening_by_target(self):
        guest_checks = {
            "ZS-GI-ACCOUNT-001": "account-policy",
            "ZS-GI-ACCOUNT-002": "account-file-permissions",
            "ZS-GI-BANNER-001": "login-banners",
            "ZS-GI-CORE-001": "core-dump-policy",
            "ZS-GI-CRON-001": "cron-at-access",
            "ZS-GI-JOURNAL-001": "journal-storage-policy",
            "ZS-GI-LOCKOUT-001": "account-lockout-policy",
            "ZS-GI-PAM-001": "password-quality-policy",
            "ZS-GI-PAM-002": "password-history-policy",
            "ZS-GI-SERVICES-001": "listening-services",
            "ZS-GI-SESSION-001": "shell-session-timeout",
            "ZS-GI-SSH-001": "effective-ssh-policy",
            "ZS-GI-SUDO-001": "sudo-session-logging",
            "ZS-GI-UMASK-001": "umask-policy",
        }
        vm_checks = {
            "ZS-GI-APPARMOR-001": "apparmor-policy",
            "ZS-GI-FILESYSTEM-001": "filesystem-module-policy",
            "ZS-GI-FIREWALL-001": "firewall-policy",
            "ZS-GI-NETWORK-001": "network-module-denylist",
            "ZS-GI-SYSCTL-001": "sysctl-baseline",
            "ZS-GI-TIME-001": "time-synchronization",
        }
        expected = {
            "cloudstack-kvm": guest_checks | vm_checks,
            "proxmox-kvm": guest_checks | vm_checks,
            "proxmox-lxc": guest_checks,
        }
        for target, checks in expected.items():
            with self.subTest(target=target):
                self.assertEqual(
                    {
                        control_id: control["scanner_check"]
                        for control_id, control in release.baseline_controls(
                            target
                        ).items()
                    },
                    checks,
                )

    def test_baseline_requires_structured_scanner_report(self):
        self.use_baseline_approval()
        scanner = self.root / "scanner-report.json"
        self.write(scanner, {})
        scanner_hash = release.digest(scanner)
        next(
            item for item in self.accepted["evidence"] if item["path"] == scanner.name
        )["sha256"] = scanner_hash
        self.accepted["checks"]["vulnerability_scan"]["evidence"] = [
            scanner_hash,
            self.accepted["vulnerability_scan"]["sbom_sha256"],
        ]
        self.accepted["vulnerability_scan"]["report_sha256"] = scanner_hash
        self.write(self.approval, self.accepted)
        with self.assertRaisesRegex(
            ValueError, "structured vulnerability scanner report"
        ):
            self.check()

    def test_new_keyless_release_rejects_a_legacy_cis_approval(self):
        args = argparse.Namespace(
            candidate=self.candidate,
            approval=self.approval,
            approval_signature=self.signature,
            reviewer=self.fingerprint,
            gpg_home=self.root,
            output=self.root / "legacy-keyless",
        )
        with (
            patch.object(release, "verify_signature"),
            self.assertRaisesRegex(ValueError, "baseline approval schema v2"),
        ):
            release.prepare_keyless(args)

    @unittest.skipUnless(shutil.which("gpg"), "GnuPG unavailable")
    def test_historical_gpg_release_verifies_and_detects_tampering(self):
        home = self.root / "gnupg"
        home.mkdir(mode=0o700)
        release.run(
            [
                "gpg",
                "--batch",
                "--homedir",
                home,
                "--passphrase",
                "",
                "--quick-generate-key",
                "Fixture <fixture@example.invalid>",
                "ed25519",
                "sign",
                "1d",
            ]
        )
        key = next(
            line.split(":")[9]
            for line in release.run(
                [
                    "gpg",
                    "--batch",
                    "--homedir",
                    home,
                    "--with-colons",
                    "--list-secret-keys",
                ]
            ).splitlines()
            if line.startswith("fpr:")
        )
        directory = self.root / "historical-gpg"
        directory.mkdir()
        artifact = directory / "image.tar.xz"
        shutil.copyfile(self.artifact, artifact)
        metadata = {
            **self.data,
            "artifact": {"path": artifact.name, "sha256": release.digest(artifact)},
            "release_fingerprint": key,
        }
        self.write(directory / "release.json", metadata)
        sums = directory / "SHA256SUMS"
        sums.write_text(
            "".join(
                f"{release.digest(directory / name)}  {name}\n"
                for name in (artifact.name, "release.json")
            )
        )
        release.run(
            [
                "gpg",
                "--batch",
                "--homedir",
                home,
                "--local-user",
                key,
                "--armor",
                "--output",
                directory / "SHA256SUMS.asc",
                "--detach-sign",
                sums,
            ]
        )
        release.verify_release(directory, key, home)
        artifact.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            release.verify_release(directory, key, home)

    def test_historical_cis_keyless_bundle_verifies_and_detects_tampering(self):
        directory = self.root / "historical-keyless"
        directory.mkdir()
        artifact = directory / "image.tar.xz"
        shutil.copyfile(self.artifact, artifact)
        metadata = {
            "schema_version": 1,
            "profile": "debian-13",
            "target": "proxmox-lxc",
            "version": "20261115-1",
            "source_commit": "a" * 40,
            "artifact": {"path": artifact.name, "sha256": release.digest(artifact)},
            "candidate_sha256": "b" * 64,
            "approval_sha256": "c" * 64,
            "cis_level_1": release.cis_benchmark("debian-13"),
            "signing": {
                "format": "sigstore-keyless",
                "issuer": release.SIGSTORE_ISSUER,
                "certificate_identity": release.SIGSTORE_IDENTITY,
            },
            "test_summary": {
                "acceptance": "passed",
                "cis_level_1": "passed",
                "platform_tests": "passed",
                "vulnerability_scan": "passed",
            },
        }
        self.write(directory / "release.json", metadata)
        self.write(
            directory / "sbom.cdx.json",
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [
                    {"type": "library", "name": "zlib", "version": "1.2.13"}
                ],
            },
        )
        self.write(
            directory / "provenance.json",
            {
                "schema_version": 1,
                "repository": release.GITHUB_REPOSITORY,
                "profile": metadata["profile"],
                "target": metadata["target"],
                "version": metadata["version"],
                "source_commit": metadata["source_commit"],
                "artifact_sha256": metadata["artifact"]["sha256"],
                "candidate_sha256": metadata["candidate_sha256"],
                "approval_sha256": metadata["approval_sha256"],
                "sbom_sha256": release.digest(directory / "sbom.cdx.json"),
                "build_run_id": 1,
                "build_run_url": f"https://github.com/{release.GITHUB_REPOSITORY}/actions/runs/1",
            },
        )
        names = (artifact.name, "release.json", "sbom.cdx.json", "provenance.json")
        (directory / "SHA256SUMS").write_text(
            "".join(f"{release.digest(directory / name)}  {name}\n" for name in names)
        )
        (directory / release.SIGSTORE_BUNDLE).write_text("{}")
        with patch.object(release, "run"):
            release.verify_keyless_release(directory)
        artifact.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            release.verify_keyless_release(directory)

    def test_keyless_bundle_rejects_private_extra_file(self):
        directory = self.root / "keyless-extra"
        directory.mkdir()
        artifact = directory / "image.tar.xz"
        shutil.copyfile(self.artifact, artifact)
        release_data = {
            "schema_version": 1,
            "profile": "debian-13",
            "target": "proxmox-lxc",
            "version": "20261115-1",
            "source_commit": "a" * 40,
            "artifact": {"path": artifact.name, "sha256": release.digest(artifact)},
            "candidate_sha256": "b" * 64,
            "approval_sha256": "c" * 64,
            "hardening_baseline": release.hardening_baseline(),
            "signing": {
                "format": "sigstore-keyless",
                "issuer": release.SIGSTORE_ISSUER,
                "certificate_identity": release.SIGSTORE_IDENTITY,
            },
            "test_summary": release.public_test_summary(),
        }
        self.write(directory / "release.json", release_data)
        self.write(
            directory / "sbom.cdx.json",
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [{"type": "library", "name": "zlib", "version": "1.2.13"}],
            },
        )
        self.write(
            directory / "provenance.json",
            {
                "schema_version": 1,
                "repository": release.GITHUB_REPOSITORY,
                "profile": "debian-13",
                "target": "proxmox-lxc",
                "version": "20261115-1",
                "source_commit": "a" * 40,
                "artifact_sha256": release.digest(artifact),
                "candidate_sha256": "b" * 64,
                "approval_sha256": "c" * 64,
                "hardening_baseline": release.hardening_baseline(),
                "sbom_sha256": release.digest(directory / "sbom.cdx.json"),
                "build_run_id": 1,
                "build_run_url": f"https://github.com/{release.GITHUB_REPOSITORY}/actions/runs/1",
            },
        )
        files = (artifact.name, "release.json", "sbom.cdx.json", "provenance.json")
        (directory / "SHA256SUMS").write_text(
            "".join(f"{release.digest(directory / name)}  {name}\n" for name in files)
        )
        (directory / "private-audit.json").write_text("private")
        with self.assertRaisesRegex(ValueError, "unexpected files"):
            release.verify_keyless_unsigned(directory)

    def test_public_sbom_requires_a_package_inventory(self):
        source = self.root / "empty-sbom.json"
        for missing_inventory in ({}, {"components": []}):
            with self.subTest(missing_inventory=missing_inventory):
                self.write(
                    source,
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.5",
                        **missing_inventory,
                    },
                )
                with self.assertRaisesRegex(ValueError, "nonempty package inventory"):
                    release.public_sbom_data(source)


if __name__ == "__main__":
    unittest.main()
