#!/usr/bin/env python3
"""Validate, sign and publish approved artifacts."""

import argparse
import base64
import binascii
from collections import Counter
import datetime
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

REPO = Path(__file__).resolve().parents[1]
PROFILES = {"debian-13", "ubuntu-26.04"}
TARGETS = {"cloudstack-kvm": ".qcow2", "proxmox-kvm": ".qcow2", "proxmox-lxc": ".tar.xz"}
COMMON_CHECKS = {
    "boot", "clone_identity", "network", "dns", "time", "ansible_idempotency",
    "patching", "reboot", "workload", "rollback", "secret_scan",
    "vulnerability_scan", "cis_coverage", "cis_remediation", "wazuh_readiness",
}
BASELINE_COMMON_CHECKS = {
    "boot",
    "clone_identity",
    "network",
    "dns",
    "time",
    "ansible_idempotency",
    "patching",
    "reboot",
    "workload",
    "rollback",
    "secret_scan",
    "vulnerability_scan",
    "zsoftly_baseline_coverage",
    "zsoftly_baseline_remediation",
    "wazuh_readiness",
}
TARGET_CHECKS = {
    "cloudstack-kvm": {"cloud_init", "guest_agent", "cloudstack_compatibility"},
    "proxmox-kvm": {"cloud_init", "guest_agent", "proxmox_compatibility"},
    "proxmox-lxc": {"unprivileged_lxc", "container_provisioning", "proxmox_compatibility"},
}
GITHUB_REPOSITORY = "zsoftly/zs-golden-images"
GITHUB_RELEASE_APPROVER_ID = 199183776
RELEASE_APPROVAL_DIRECTORY = "release-approvals"
RELEASE_ENVIRONMENT = "golden-image-release"
SECURITY_AUTHORIZATION_KEY = (
    REPO / RELEASE_APPROVAL_DIRECTORY / "security-authorization.asc"
)
# Security supplies the full primary fingerprint with its separately reviewed role key.
SECURITY_AUTHORIZATION_FINGERPRINT = "12A45B1703FC4B7A5F3B9EA774FFACF3A95F0027"
GITHUB_MAX_ASSET = 2 * 1024**3
SIGSTORE_ISSUER = "https://token.actions.githubusercontent.com"
SIGSTORE_IDENTITY = (
    "https://github.com/zsoftly/zs-golden-images/.github/workflows/"
    "sign-golden-image.yml@refs/heads/main"
)
SIGSTORE_BUNDLE = "SHA256SUMS.sigstore.json"
KEYLESS_METADATA = ("release.json", "sbom.cdx.json", "provenance.json")
BASELINE_CATALOG = REPO / "audit/zsoftly-hardening-baseline-v1.json"
MAX_SNAPSHOT_BYTES = 64 * 1024**2


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    result = hashlib.sha256()
    with regular(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


def snapshot(path):
    path = Path(path).absolute()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        metadata = os.fstat(descriptor)
        require(
            stat.S_ISREG(metadata.st_mode),
            f"Expected regular file: {path}",
        )
        require(
            metadata.st_size <= MAX_SNAPSHOT_BYTES,
            f"Snapshot exceeds {MAX_SNAPSHOT_BYTES} byte limit: {path}",
        )
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            contents = stream.read(MAX_SNAPSHOT_BYTES + 1)
        require(
            len(contents) <= MAX_SNAPSHOT_BYTES,
            f"Snapshot exceeds {MAX_SNAPSHOT_BYTES} byte limit: {path}",
        )
        return contents
    finally:
        os.close(descriptor)


def regular(path):
    path = Path(path).absolute()
    require(path.is_file() and not path.is_symlink(), f"Expected regular file: {path}")
    return path


def load(path):
    return load_bytes(snapshot(path))


def load_bytes(data):
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            require(key not in obj, f"Duplicate JSON key: {key}")
            obj[key] = value
        return obj

    return json.loads(data, object_pairs_hook=unique)


def run(argv):
    return subprocess.run([str(item) for item in argv], check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def fingerprint(value):
    require(isinstance(value, str) and bool(
        re.fullmatch(r"[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", value)
    ),
            "Use a full trusted OpenPGP fingerprint")
    return value.upper()


def verify_signature(data, signature, expected, home):
    expected = fingerprint(expected)
    output = run(["gpg", "--batch", "--homedir", home, "--status-fd", "1",
                  "--verify", regular(signature), regular(data)])
    signatures = [line.split()[2:] for line in output.splitlines()
                  if line.startswith("[GNUPG:] VALIDSIG ")]
    require(len(signatures) == 1 and expected in (signatures[0][0], signatures[0][-1]),
            "Signature does not match the explicitly trusted fingerprint")
    require(not any(f"[GNUPG:] {bad} " in output for bad in
                    ("EXPKEYSIG", "EXPSIG", "REVKEYSIG", "BADSIG", "ERRSIG")),
            "Expired, revoked or invalid signature")


def verify_snapshot_signature(data, signature, expected, home):
    with tempfile.TemporaryDirectory() as temporary:
        snapshot_path = Path(temporary) / "approval.json"
        snapshot_path.write_bytes(data)
        verify_signature(snapshot_path, signature, expected, home)


def authorization_trust(fingerprint_value, public_key):
    trusted_fingerprint = fingerprint(fingerprint_value)
    require(
        isinstance(public_key, str)
        and 0 < len(public_key) <= 64 * 1024
        and "-----BEGIN PGP PUBLIC KEY BLOCK-----" in public_key
        and "-----END PGP PUBLIC KEY BLOCK-----" in public_key,
        "Release authorization public key is missing or malformed",
    )
    return trusted_fingerprint, public_key


def verify_release_authorization(data, signature, trusted_fingerprint, public_key):
    require(
        signature.startswith(b"-----BEGIN PGP SIGNATURE-----\n")
        and signature.rstrip().endswith(b"-----END PGP SIGNATURE-----"),
        "Release authorization signature must be ASCII-armored",
    )
    trusted_fingerprint, public_key = authorization_trust(
        trusted_fingerprint, public_key
    )
    with tempfile.TemporaryDirectory() as temporary:
        home = Path(temporary) / "gnupg"
        home.mkdir(mode=0o700)
        key = home / "authorization.asc"
        approval = Path(temporary) / "approval.sha256"
        detached_signature = Path(temporary) / "approval.sha256.asc"
        key.write_text(public_key)
        approval.write_bytes(data)
        detached_signature.write_bytes(signature)
        for path in (key, approval, detached_signature):
            path.chmod(0o600)
        run(["gpg", "--batch", "--homedir", home, "--import", key])
        output = run(["gpg", "--batch", "--homedir", home, "--with-colons",
                      "--list-keys"])
        records = [line.split(":") for line in output.splitlines()]
        primary_fingerprints = []
        for index, fields in enumerate(records):
            if fields[0] == "pub":
                require(
                    index + 1 < len(records)
                    and records[index + 1][0] == "fpr"
                    and len(records[index + 1]) > 9,
                    "Release authorization public key is malformed",
                )
                primary_fingerprints.append(records[index + 1][9].upper())
        require(
            primary_fingerprints == [trusted_fingerprint],
            "Release authorization public key does not match the trusted fingerprint",
        )
        verify_signature(approval, detached_signature, trusted_fingerprint, home)


def candidate(path, *, with_snapshot=False):
    path = Path(path).absolute()
    candidate_bytes = snapshot(path)
    data = load_bytes(candidate_bytes)
    require(isinstance(data, dict), "Candidate must be a JSON object")
    require(data.get("schema_version") == 1, "Unsupported candidate schema")
    require(data.get("profile") in PROFILES and data.get("target") in TARGETS,
            "Unsupported profile or target")
    require(isinstance(data.get("version"), str) and
            re.fullmatch(r"[0-9]{8}(?:-[a-z0-9][a-z0-9.-]{0,31})?", data["version"]) and
            ".." not in data["version"] and not data["version"].endswith((".", ".lock")),
            "Version must be a tag-safe YYYYMMDD or YYYYMMDD-revision")
    datetime.datetime.strptime(data["version"][:8], "%Y%m%d")
    require(bool(re.fullmatch(r"[0-9a-f]{40}", data.get("source_commit", ""))),
            "Missing source commit")
    item = data.get("artifact", {})
    artifact = regular(path.parent / item.get("path", ""))
    require(artifact.name.endswith(TARGETS[data["target"]]), "Wrong artifact extension")
    require(artifact.stat().st_size > 0 and digest(artifact) == item.get("sha256"),
            "Artifact missing, empty or checksum mismatch")
    if with_snapshot:
        return data, artifact, candidate_bytes
    return data, artifact


def inspect_artifact(path, target):
    if TARGETS[target] == ".qcow2":
        info = json.loads(run(["qemu-img", "info", "--output=json", "-f", "qcow2", path]))
        require(info.get("format") == "qcow2" and info.get("virtual-size", 0) > 0,
                "Not a QCOW2 disk")
        require(not info.get("backing-filename") and not info.get("data-file") and
                not info.get("format-specific", {}).get("data", {}).get("data-file"),
                "Release disk must be self-contained")
        require(not info.get("snapshots"), "Release disk must not contain internal snapshots")
        run(["qemu-img", "check", "-f", "qcow2", path])
    else:
        required = {"etc/machine-id", "etc/golden-image.json", "etc/resolv.conf"}
        os_release = False
        seen = set()
        with tarfile.open(path, "r:xz") as archive:
            for member in archive:
                name = PurePosixPath(member.name)
                require(not name.is_absolute() and ".." not in name.parts,
                        "Unsafe archive member path")
                require(str(name) not in seen, "Duplicate archive member")
                seen.add(str(name))
                if name == PurePosixPath("."):
                    require(member.isdir() and (member.uid, member.gid, member.mode) == (0, 0, 0o755),
                            "LXC archive root must be a root-owned mode 0755 directory")
                if str(name) in {"etc/os-release", "usr/lib/os-release"} and member.isfile():
                    os_release = True
                if str(name) in {"etc/resolv.conf", "etc/resolv.conf.ORIG"}:
                    require(member.isfile() and member.size == 0,
                            "Image resolver configuration must be a regular empty file")
                if str(name) in required:
                    require(member.isfile(), f"Required image identity is not a file: {name}")
                    if str(name) == "etc/machine-id":
                        require(member.size == 0, "Image contains a machine ID")
                    required.remove(str(name))
                require(not str(name).startswith("etc/ssh/ssh_host_"),
                        "Image contains an SSH host key")
                require(str(name) not in {"root/.ssh/authorized_keys", "var/ossec/etc/client.keys"},
                        "Image contains an access or enrollment identity")
        require("." in seen, "LXC archive lacks its root directory entry")
        require(not required and os_release, "Archive lacks required OS/image identity files")


def cis_benchmark(profile):
    version = load(REPO / "audit/pins.json")["profiles"][profile]["benchmark_version"]
    return {"family": "CIS", "profile": profile, "version": version, "level": 1, "system_type": "Server"}


def baseline_catalog():
    catalog = load(BASELINE_CATALOG)
    require(
        isinstance(catalog, dict)
        and catalog.get("schema_version") == 1
        and isinstance(catalog.get("baseline"), dict)
        and set(catalog["baseline"]) == {"name", "version"}
        and catalog["baseline"].get("name") == "zsoftly-hardened"
        and isinstance(catalog["baseline"].get("version"), str)
        and catalog["baseline"]["version"]
        and isinstance(catalog.get("controls"), list)
        and catalog["controls"],
        "Invalid ZSoftly hardening baseline catalog",
    )
    identifiers = set()
    for control in catalog["controls"]:
        require(
            isinstance(control, dict)
            and set(control) == {"id", "scanner_check", "targets"}
            and isinstance(control["id"], str)
            and re.fullmatch(r"ZS-GI-[A-Z]+-[0-9]{3}", control["id"])
            and control["id"] not in identifiers
            and isinstance(control["scanner_check"], str)
            and re.fullmatch(r"[a-z][a-z0-9-]*", control["scanner_check"])
            and isinstance(control["targets"], list)
            and control["targets"]
            and set(control["targets"]) <= set(TARGETS),
            "Invalid ZSoftly hardening baseline control",
        )
        identifiers.add(control["id"])
    return catalog


def hardening_baseline():
    catalog = baseline_catalog()
    return {**catalog["baseline"], "inventory_sha256": digest(BASELINE_CATALOG)}


def baseline_controls(target):
    return {
        control["id"]: control
        for control in baseline_catalog()["controls"]
        if target in control["targets"]
    }


CLEARED_VENDOR_STATUS = {"not-affected", "fixed-in-installed-version"}
MATERIAL_VENDOR_SEVERITY = {"critical", "high"}


def verify_vulnerability_scan(scan, checks, reports, *, structured_report=False):
    require(
        isinstance(scan.get("tool"), str)
        and scan["tool"]
        and isinstance(scan.get("version"), str)
        and scan["version"]
        and bool(re.fullmatch(r"[0-9a-f]{64}", scan.get("database_sha256", "")))
        and scan.get("report_sha256") in checks["vulnerability_scan"]["evidence"]
        and scan.get("sbom_sha256") in checks["vulnerability_scan"]["evidence"]
        and bool(re.fullmatch(r"[0-9a-f]{64}", scan.get("public_sbom_sha256", ""))),
        "Missing scanner identity, database hash, full report, or SBOM",
    )
    database_date = datetime.date.fromisoformat(scan.get("database_updated", ""))
    age = (datetime.datetime.now(datetime.timezone.utc).date() - database_date).days
    require(0 <= age <= 7, "Scanner database must be no older than seven days")
    require(type(scan.get("fixable_critical")) is int and scan["fixable_critical"] == 0 and
            type(scan.get("fixable_high")) is int and scan["fixable_high"] == 0,
            "Every fixable critical and high finding must be patched before release")
    residuals = scan.get("residual_findings", [])
    require(isinstance(residuals, list), "Residual findings must be a list")
    require(type(scan.get("critical")) is int and type(scan.get("high")) is int,
            "Critical and high counts must be integers")
    require(scan["critical"] == sum(item.get("severity") == "critical" for item in residuals) and
            scan["high"] == sum(item.get("severity") == "high" for item in residuals),
            "Residual register must account for every critical and high finding")
    today = datetime.datetime.now(datetime.timezone.utc).date()
    for item in residuals:
        require(isinstance(item, dict), "Residual finding must be an object")
        require(bool(re.fullmatch(r"CVE-\d{4}-\d{4,}", item.get("cve", ""))) and
                isinstance(item.get("package"), str) and item["package"].strip() and
                item.get("severity") in {"critical", "high"} and
                isinstance(item.get("vendor_status"), str) and item["vendor_status"].strip() and
                isinstance(item.get("vendor_severity"), str) and item["vendor_severity"].strip() and
                isinstance(item.get("justification"), str) and item["justification"].strip() and
                isinstance(item.get("mitigation"), str) and item["mitigation"].strip(),
                f"Residual finding is missing its register fields: {item.get('cve')}")
        require(item.get("fix_available") is False and item.get("actively_exploited") in {True, False},
                f"Residual finding must record fix and exploitation status: {item.get('cve')}")
        reviewed = datetime.date.fromisoformat(item.get("review_date", ""))
        expires = datetime.date.fromisoformat(item.get("expires", ""))
        require(reviewed <= today <= expires, f"Residual finding review is missing or expired: {item.get('cve')}")
        needs_acceptance = item["actively_exploited"] is True or (
            item["vendor_severity"].lower() in MATERIAL_VENDOR_SEVERITY
            and item["vendor_status"] not in CLEARED_VENDOR_STATUS
        )
        if needs_acceptance:
            require(
                item.get("accepted") is True,
                "Unresolved vendor high/critical or exploited finding needs explicit approval: "
                f"{item.get('cve')}",
            )
    report = reports.get(scan["report_sha256"])
    if structured_report:
        require(
            isinstance(report, dict) and isinstance(report.get("Results"), list),
            "Schema v2 approval needs a structured vulnerability scanner report",
        )
    if isinstance(report, dict) and isinstance(report.get("Results"), list):
        observed = {"critical": 0, "high": 0, "fixable_critical": 0, "fixable_high": 0}
        findings = Counter()
        for result in report["Results"]:
            for vuln in result.get("Vulnerabilities") or []:
                severity = str(vuln.get("Severity", "")).lower()
                if severity not in {"critical", "high"}:
                    continue
                finding = (vuln.get("VulnerabilityID"), vuln.get("PkgName"), severity)
                require(
                    all(isinstance(item, str) and item for item in finding[:2]),
                    "Structured vulnerability report has an invalid finding identity",
                )
                findings[finding] += 1
                observed[severity] += 1
                if vuln.get("FixedVersion"):
                    observed["fixable_" + severity] += 1
        require(observed["critical"] == scan["critical"] and observed["high"] == scan["high"] and
                observed["fixable_critical"] == 0 and observed["fixable_high"] == 0,
                "Full vulnerability report does not match the residual register")
        if structured_report:
            residual_findings = Counter(
                (item["cve"], item["package"], item["severity"]) for item in residuals
            )
            require(
                residual_findings == findings,
                "Residual register must match the vulnerability scanner report",
            )


def verify_cis_coverage(data, checks, reports):
    coverage = checks["cis_coverage"]["evidence"]
    require(len(coverage) == 1, "Supply one reviewed CIS coverage report")
    report_hash = coverage[0]
    report = reports[report_hash]
    require(isinstance(report, dict) and report.get("coverage") == "complete" and
            report.get("raw_provenance") == "verified" and report.get("promotion_allowed") is True,
            "CIS coverage evidence must be JSON with complete, verified coverage and promotion allowed")
    benchmark = cis_benchmark(data["profile"])
    require(report.get("benchmark") == benchmark and
            type(report["benchmark"]["level"]) is int and
            report.get("target") == data["target"] and report.get("artifact_sha256") == data["artifact"]["sha256"],
            "CIS Level 1 report must match the pinned benchmark, target and image digest")
    inventory_hash = report.get("control_inventory_sha256")
    inventory = reports.get(inventory_hash)
    require(inventory_hash != report_hash and isinstance(inventory, dict) and
            inventory.get("benchmark") == benchmark, "Missing reviewed CIS Level 1 control inventory")
    controls = inventory.get("control_ids")
    require(isinstance(controls, list) and controls and
            all(isinstance(item, str) and item.strip() == item and item for item in controls) and
            len(set(controls)) == len(controls), "Invalid CIS control inventory")
    results = report.get("controls")
    require(isinstance(results, dict) and set(results) == set(controls),
            "CIS coverage report must assess every reviewed control")
    for control_id, result in results.items():
        require(isinstance(result, dict), f"Invalid CIS result: {control_id}")
        status = result.get("status")
        require(status in {"passed", "not_applicable", "host_inherited"},
                f"CIS control must pass or have an assessed disposition: {control_id}")
        if status == "host_inherited":
            require(data["target"] == "proxmox-lxc", f"Host inheritance is limited to LXC: {control_id}")
        proof = result.get("evidence_sha256")
        require(proof in reports and proof not in {report_hash, inventory_hash},
                f"CIS control is missing bound supporting evidence: {control_id}")
        if status != "passed":
            require(isinstance(result.get("rationale"), str) and result["rationale"].strip(),
                    f"CIS disposition requires a rationale: {control_id}")
    require(any(result["status"] == "passed" for result in results.values()),
            "CIS assessment has no passing guest controls")


def verify_baseline_coverage(data, accepted, checks, reports):
    baseline = hardening_baseline()
    require(
        accepted.get("hardening_baseline") == baseline,
        "Approval does not bind the repository-pinned ZSoftly hardening baseline",
    )
    coverage = checks["zsoftly_baseline_coverage"]["evidence"]
    require(len(coverage) == 1, "Supply one reviewed ZSoftly baseline coverage report")
    report_hash = coverage[0]
    report = reports[report_hash]
    require(
        isinstance(report, dict)
        and report.get("schema_version") == 1
        and report.get("hardening_baseline") == baseline
        and report.get("coverage") == "complete"
        and report.get("raw_provenance") == "verified"
        and report.get("promotion_allowed") is True
        and report.get("target") == data["target"]
        and report.get("artifact_sha256") == data["artifact"]["sha256"],
        "ZSoftly baseline coverage must bind the inventory, target, and image digest",
    )
    controls = baseline_controls(data["target"])
    results = report.get("controls")
    require(
        isinstance(results, dict) and set(results) == set(controls),
        "ZSoftly baseline coverage must assess every applicable control",
    )
    for control_id, result in results.items():
        require(
            isinstance(result, dict), f"Invalid ZSoftly baseline result: {control_id}"
        )
        disposition = result.get("disposition")
        require(
            disposition in {"passed", "not_applicable", "manual_verified"}
            and result.get("scanner_check") == controls[control_id]["scanner_check"],
            f"ZSoftly baseline control has an invalid disposition or scanner mapping: {control_id}",
        )
        proof = result.get("evidence_sha256")
        require(
            proof in reports and proof != report_hash,
            f"ZSoftly baseline control is missing bound supporting evidence: {control_id}",
        )
        if disposition != "passed":
            require(
                isinstance(result.get("rationale"), str)
                and result["rationale"].strip(),
                f"ZSoftly baseline disposition requires a rationale: {control_id}",
            )
    require(
        any(result["disposition"] == "passed" for result in results.values()),
        "ZSoftly baseline assessment has no passing controls",
    )


def approval(candidate_path, approval_path, signature, reviewer, home):
    data, artifact, candidate_bytes = candidate(candidate_path, with_snapshot=True)
    approval_bytes = snapshot(approval_path)
    verify_snapshot_signature(approval_bytes, signature, reviewer, home)
    accepted = load_bytes(approval_bytes)
    require(isinstance(accepted, dict), "Approval must be a JSON object")
    require(accepted.get("schema_version") in {1, 2}, "Unsupported approval schema")
    require(
        accepted.get("candidate_sha256") == digest_bytes(candidate_bytes),
        "Approval is for another candidate manifest",
    )
    require(accepted.get("artifact_sha256") == digest(artifact),
            "Approval is for another artifact")
    require(
        type(accepted.get("build_run_id")) is int and accepted["build_run_id"] > 0,
        "Approval must bind a positive candidate build run ID",
    )
    expires = datetime.date.fromisoformat(accepted.get("expires", ""))
    require(expires >= datetime.datetime.now(datetime.timezone.utc).date(), "Approval expired")
    evidence = accepted.get("evidence", [])
    require(isinstance(evidence, list) and evidence, "No test evidence")
    hashes = set()
    reports = {}
    evidence_bytes = {}
    for item in evidence:
        file = Path(approval_path).parent / item["path"]
        contents = snapshot(file)
        require(
            digest_bytes(contents) == item.get("sha256"),
            "Test evidence checksum mismatch",
        )
        require(item["sha256"] not in hashes, "Duplicate evidence identity")
        hashes.add(item["sha256"])
        try:
            report = load_bytes(contents)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            if isinstance(error, json.JSONDecodeError):
                require(
                    not re.search(
                        r"^(?:Coverage:\s*incomplete\b|Promotion:\s*BLOCKED\b|"
                        r"Raw input provenance:\s*unverified\b)",
                        error.doc,
                        re.MULTILINE | re.IGNORECASE,
                    ),
                    "Incomplete or unverified audit evidence cannot approve release",
                )
            if file.suffix == ".json":
                raise
            report = None
        reports[item["sha256"]] = report
        evidence_bytes[item["sha256"]] = contents
        if isinstance(report, dict):
            require(report.get("coverage") != "incomplete" and
                    report.get("promotion_allowed") is not False and
                    report.get("raw_provenance") != "unverified",
                    "Incomplete or unverified audit evidence cannot approve release")
    checks = accepted.get("checks", {})
    required_common = (
        COMMON_CHECKS if accepted["schema_version"] == 1 else BASELINE_COMMON_CHECKS
    )
    required = required_common | TARGET_CHECKS[data["target"]]
    require(set(checks) == required, "Missing or unexpected acceptance checks")
    for name, result in checks.items():
        require(result.get("status") == "passed" and isinstance(result.get("evidence"), list)
                and result["evidence"] and set(result["evidence"]) <= hashes,
                f"Acceptance check has no passing bound evidence: {name}")
    if accepted["schema_version"] == 1:
        verify_cis_coverage(data, checks, reports)
    else:
        verify_baseline_coverage(data, accepted, checks, reports)
    verify_vulnerability_scan(
        accepted.get("vulnerability_scan", {}),
        checks,
        reports,
        structured_report=accepted["schema_version"] == 2,
    )
    inspect_artifact(artifact, data["target"])
    accepted["_candidate_sha256"] = digest_bytes(candidate_bytes)
    accepted["_approval_sha256"] = digest_bytes(approval_bytes)
    accepted["_evidence_bytes"] = evidence_bytes
    return data, artifact, accepted


def new_directory(path):
    path = Path(path)
    require(path.is_absolute() and not path.exists() and not path.is_symlink(),
            "Output must be a new absolute directory")
    require(path.parent.is_dir(), "Output parent must already exist")
    require(not path.parent.resolve().is_relative_to(REPO), "Keep artifacts outside checkout")
    path.mkdir(mode=0o700)
    return path


def checksum_entries(directory, names):
    entries = {}
    for line in regular(Path(directory) / "SHA256SUMS").read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        require(match is not None and match[2] not in entries, "Invalid checksum entry")
        require(match[2] in names, "Unexpected release checksum member")
        require(
            digest(regular(Path(directory) / match[2])) == match[1],
            "Release checksum mismatch",
        )
        entries[match[2]] = match[1]
    require(set(entries) == set(names), "Release checksum members are incomplete")
    return entries


def public_sbom_data(source):
    source = load_bytes(source) if isinstance(source, bytes) else load(source)
    require(
        isinstance(source, dict)
        and source.get("bomFormat") == "CycloneDX"
        and isinstance(source.get("specVersion"), str),
        "Source SBOM must be a CycloneDX JSON document",
    )
    source_components = source.get("components")
    require(
        isinstance(source_components, list) and source_components,
        "Source SBOM must contain a nonempty package inventory",
    )
    components = []
    for component in source_components:
        require(isinstance(component, dict), "Source SBOM has an invalid component")
        public = {
            key: component[key]
            for key in ("type", "name", "version", "purl")
            if key in component
        }
        require(
            all(isinstance(value, str) and value.strip() for value in public.values())
            and {"type", "name", "version"} <= set(public),
            "Source SBOM component lacks public package identity",
        )
        components.append(public)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": source["specVersion"],
        "version": 1,
        "components": sorted(
            components,
            key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")),
        ),
    }


def write_public_sbom(source, output, expected=None):
    output = Path(output)
    require(
        output.is_absolute()
        and not output.exists()
        and not output.is_symlink()
        and output.parent.is_dir(),
        "Public SBOM output must be a new absolute file",
    )
    document = json.dumps(public_sbom_data(source), sort_keys=True, indent=2) + "\n"
    actual = hashlib.sha256(document.encode("utf-8")).hexdigest()
    require(
        expected is None or actual == expected,
        "Public SBOM checksum does not match the signed approval",
    )
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(document)
    return output, actual


def public_sbom(accepted, output):
    scan = accepted["vulnerability_scan"]
    source_hash = scan["sbom_sha256"]
    source = accepted["_evidence_bytes"].get(source_hash)
    require(source is not None, "Approved source SBOM is missing or ambiguous")
    document = json.dumps(public_sbom_data(source), sort_keys=True, indent=2) + "\n"
    actual = hashlib.sha256(document.encode("utf-8")).hexdigest()
    require(
        actual == scan["public_sbom_sha256"],
        "Public SBOM checksum does not match the signed approval",
    )
    Path(output).write_text(document, encoding="utf-8", newline="\n")
    return output, actual


def public_test_summary():
    return {
        "acceptance": "passed",
        "hardening_baseline": "passed",
        "platform_tests": "passed",
        "vulnerability_scan": "passed",
    }


def keyless_metadata(directory, *, allow_legacy=False):
    directory = Path(directory)
    data, artifact = candidate(directory / "release.json")
    if allow_legacy and "cis_level_1" in data:
        return legacy_keyless_metadata(directory, data, artifact)
    allowed_metadata = {
        "schema_version",
        "profile",
        "target",
        "version",
        "source_commit",
        "artifact",
        "hardening_baseline",
        "candidate_sha256",
        "approval_sha256",
        "signing",
        "test_summary",
    }
    require(
        set(data) == allowed_metadata
        and set(data["artifact"]) == {"path", "sha256"}
        and data["hardening_baseline"] == hardening_baseline()
        and data["signing"]
        == {
            "format": "sigstore-keyless",
            "issuer": SIGSTORE_ISSUER,
            "certificate_identity": SIGSTORE_IDENTITY,
        }
        and all(
            re.fullmatch(r"[0-9a-f]{64}", data[key])
            for key in ("candidate_sha256", "approval_sha256")
        ),
        "Invalid public ZSoftly baseline release metadata",
    )
    require(
        artifact.parent.resolve() == directory.resolve()
        and data["artifact"]["path"] == artifact.name,
        "Artifact must be inside release directory",
    )
    sbom = load(directory / "sbom.cdx.json")
    require(
        sbom == public_sbom_data(directory / "sbom.cdx.json"),
        "Release SBOM is not the public CycloneDX projection",
    )
    require(
        data.get("test_summary") == public_test_summary(),
        "Release test summary is missing or contains private details",
    )
    provenance = load(directory / "provenance.json")
    allowed = {
        "schema_version",
        "repository",
        "profile",
        "target",
        "version",
        "source_commit",
        "artifact_sha256",
        "candidate_sha256",
        "approval_sha256",
        "hardening_baseline",
        "sbom_sha256",
        "build_run_id",
        "build_run_url",
    }
    require(
        set(provenance) == allowed
        and provenance["schema_version"] == 1
        and provenance["repository"] == GITHUB_REPOSITORY,
        "Invalid public provenance",
    )
    for key in ("profile", "target", "version", "source_commit"):
        require(
            provenance[key] == data[key], "Provenance does not match release metadata"
        )
    require(
        provenance["artifact_sha256"] == data["artifact"]["sha256"]
        and provenance["candidate_sha256"] == data.get("candidate_sha256")
        and provenance["approval_sha256"] == data.get("approval_sha256")
        and provenance["hardening_baseline"] == data["hardening_baseline"]
        and provenance["sbom_sha256"] == digest(directory / "sbom.cdx.json"),
        "Provenance hashes do not match release",
    )
    require(
        type(provenance["build_run_id"]) is int
        and provenance["build_run_id"] > 0
        and provenance["build_run_url"]
        == f"https://github.com/{GITHUB_REPOSITORY}/actions/runs/{provenance['build_run_id']}",
        "Invalid public build run provenance",
    )
    return data, artifact, provenance


def legacy_keyless_metadata(directory, data, artifact):
    """Verify historical keyless bundles without allowing them to be promoted."""
    allowed_metadata = {
        "schema_version",
        "profile",
        "target",
        "version",
        "source_commit",
        "artifact",
        "cis_level_1",
        "candidate_sha256",
        "approval_sha256",
        "signing",
        "test_summary",
    }
    require(
        set(data) == allowed_metadata
        and set(data["artifact"]) == {"path", "sha256"}
        and data["cis_level_1"] == cis_benchmark(data["profile"])
        and data["signing"]
        == {
            "format": "sigstore-keyless",
            "issuer": SIGSTORE_ISSUER,
            "certificate_identity": SIGSTORE_IDENTITY,
        }
        and all(
            re.fullmatch(r"[0-9a-f]{64}", data[key])
            for key in ("candidate_sha256", "approval_sha256")
        ),
        "Invalid historical keyless release metadata",
    )
    require(
        artifact.parent.resolve() == Path(directory).resolve()
        and data["artifact"]["path"] == artifact.name,
        "Artifact must be inside release directory",
    )
    sbom = load(Path(directory) / "sbom.cdx.json")
    require(
        sbom == public_sbom_data(Path(directory) / "sbom.cdx.json"),
        "Release SBOM is not the public CycloneDX projection",
    )
    require(
        data.get("test_summary")
        == {
            "acceptance": "passed",
            "cis_level_1": "passed",
            "platform_tests": "passed",
            "vulnerability_scan": "passed",
        },
        "Historical release test summary is invalid",
    )
    provenance = load(Path(directory) / "provenance.json")
    allowed = {
        "schema_version",
        "repository",
        "profile",
        "target",
        "version",
        "source_commit",
        "artifact_sha256",
        "candidate_sha256",
        "approval_sha256",
        "sbom_sha256",
        "build_run_id",
        "build_run_url",
    }
    require(
        set(provenance) == allowed
        and provenance["schema_version"] == 1
        and provenance["repository"] == GITHUB_REPOSITORY,
        "Invalid historical public provenance",
    )
    for key in ("profile", "target", "version", "source_commit"):
        require(
            provenance[key] == data[key], "Provenance does not match release metadata"
        )
    require(
        provenance["artifact_sha256"] == data["artifact"]["sha256"]
        and provenance["candidate_sha256"] == data["candidate_sha256"]
        and provenance["approval_sha256"] == data["approval_sha256"]
        and provenance["sbom_sha256"] == digest(Path(directory) / "sbom.cdx.json"),
        "Provenance hashes do not match release",
    )
    require(
        type(provenance["build_run_id"]) is int
        and provenance["build_run_id"] > 0
        and provenance["build_run_url"]
        == f"https://github.com/{GITHUB_REPOSITORY}/actions/runs/{provenance['build_run_id']}",
        "Invalid public build run provenance",
    )
    return data, artifact, provenance


def verify_keyless_contents(directory, *, signed=False, allow_legacy=False):
    directory = Path(directory)
    data, artifact, provenance = keyless_metadata(directory, allow_legacy=allow_legacy)
    expected = {artifact.name, *KEYLESS_METADATA}
    checksum_entries(directory, expected)
    expected.add("SHA256SUMS")
    if signed:
        expected.add(SIGSTORE_BUNDLE)
    require(
        {path.name for path in directory.iterdir()} == expected,
        "Keyless release directory contains unexpected files",
    )
    return data, provenance


def verify_keyless_unsigned(directory):
    return verify_keyless_contents(directory)


def verify_keyless_release(directory):
    data, provenance = verify_keyless_contents(
        directory, signed=True, allow_legacy=True
    )
    directory = Path(directory)
    bundle = regular(directory / SIGSTORE_BUNDLE)
    run(
        [
            "cosign",
            "verify-blob",
            directory / "SHA256SUMS",
            "--bundle",
            bundle,
            "--certificate-identity",
            SIGSTORE_IDENTITY,
            "--certificate-oidc-issuer",
            SIGSTORE_ISSUER,
        ]
    )
    return data, provenance


def prepare(args):
    raise ValueError(
        "Legacy GPG release preparation is retired. Verify historical releases only; "
        "new releases require prepare-keyless and ZSoftly baseline approval schema v2"
    )


def prepare_keyless(args):
    data, artifact, accepted = approval(
        args.candidate,
        args.approval,
        args.approval_signature,
        args.reviewer,
        args.gpg_home,
    )
    require(
        accepted["schema_version"] == 2,
        "New keyless releases require ZSoftly baseline approval schema v2",
    )
    output = new_directory(args.output)
    name = f"zs-{data['profile']}-{data['target']}-{data['version']}{TARGETS[data['target']]}"
    shutil.copyfile(artifact, output / name)
    require(
        digest(output / name) == data["artifact"]["sha256"],
        "Artifact changed while copying",
    )
    _, public_sbom_sha256 = public_sbom(accepted, output / "sbom.cdx.json")
    metadata = {
        key: data[key]
        for key in ("schema_version", "profile", "target", "version", "source_commit")
    }
    metadata.update(
        artifact={"path": name, "sha256": digest(output / name)},
        hardening_baseline=hardening_baseline(),
        candidate_sha256=accepted["_candidate_sha256"],
        approval_sha256=accepted["_approval_sha256"],
        test_summary=public_test_summary(),
        signing={
            "format": "sigstore-keyless",
            "issuer": SIGSTORE_ISSUER,
            "certificate_identity": SIGSTORE_IDENTITY,
        },
    )
    (output / "release.json").write_text(
        json.dumps(metadata, sort_keys=True, indent=2) + "\n"
    )
    provenance = {
        "schema_version": 1,
        "repository": GITHUB_REPOSITORY,
        **{key: data[key] for key in ("profile", "target", "version", "source_commit")},
        "artifact_sha256": metadata["artifact"]["sha256"],
        "candidate_sha256": metadata["candidate_sha256"],
        "approval_sha256": metadata["approval_sha256"],
        "hardening_baseline": metadata["hardening_baseline"],
        "sbom_sha256": public_sbom_sha256,
        "build_run_id": accepted["build_run_id"],
        "build_run_url": f"https://github.com/{GITHUB_REPOSITORY}/actions/runs/{accepted['build_run_id']}",
    }
    (output / "provenance.json").write_text(
        json.dumps(provenance, sort_keys=True, indent=2) + "\n"
    )
    files = sorted([name, *KEYLESS_METADATA])
    (output / "SHA256SUMS").write_text(
        "".join(f"{digest(output / file)}  {file}\n" for file in files)
    )
    verify_keyless_unsigned(output)
    print(f"[OK] Keyless release prepared at {output}; nothing published")


def verify_release(directory, signer, home):
    directory = Path(directory)
    verify_signature(directory / "SHA256SUMS", directory / "SHA256SUMS.asc", signer, home)
    entries = {}
    for line in regular(directory / "SHA256SUMS").read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        require(match is not None and match[2] not in entries, "Invalid checksum entry")
        require(digest(regular(directory / match[2])) == match[1], "Release checksum mismatch")
        entries[match[2]] = match[1]
    data, artifact = candidate(directory / "release.json")
    require(artifact.parent.resolve() == directory.resolve() and
            data["artifact"]["path"] == artifact.name, "Artifact must be inside release directory")
    require(set(entries) == {"release.json", artifact.name}, "Unexpected release checksum members")
    require(set(p.name for p in directory.iterdir()) == set(entries) | {"SHA256SUMS", "SHA256SUMS.asc"},
            "Release directory contains unexpected files")
    require(data.get("release_fingerprint") == fingerprint(signer), "Release signer mismatch")
    return data


def publish(args):
    raise ValueError(
        "Legacy GPG object-storage publication is retired. New public releases use "
        "the keyless GitHub release workflow; historical releases remain verifiable"
    )


def github_api(endpoint, *flags):
    return json.loads(run(["gh", "api", "--hostname", "github.com", *flags,
                           f"repos/{GITHUB_REPOSITORY}/{endpoint}"]))


def github_list(endpoint):
    return [item for page in github_api(endpoint, "--paginate", "--slurp") for item in page]


def github_release_assets(release_id, expected, complete=False):
    actual = {}
    for asset in github_list(f"releases/{release_id}/assets"):
        name = asset["name"]
        require(name in expected and name not in actual, "Unexpected GitHub release asset")
        size, checksum = expected[name]
        require(not (asset["state"] == "starter" and asset["size"] == 0),
                f"GitHub left an empty upload placeholder for {name}. Remove it from the draft before retrying.")
        require(asset["state"] == "uploaded" and asset["size"] == size and
                asset.get("digest") == f"sha256:{checksum}",
                f"GitHub asset size or digest mismatch: {name}")
        actual[name] = asset
    require(not complete or actual.keys() == expected.keys(), "GitHub release is missing verified assets")
    return actual


def github_tag(tag, commit, published=False):
    refs = github_api(f"git/matching-refs/tags/{tag}")
    exact = [ref["object"] for ref in refs if ref["ref"] == f"refs/tags/{tag}"]
    require(len(exact) == 1 if published else len(exact) <= 1, "Unexpected GitHub tag state")
    require(all(ref["type"] == "commit" and ref["sha"] == commit for ref in exact),
            "GitHub tag points to a different source commit")
    return bool(exact)


def publish_github(args):
    raise ValueError(
        "Legacy GPG GitHub publication is retired. New public releases use "
        "stage-keyless, sign-keyless-github, and publish-keyless"
    )


def keyless_tag(data):
    return f"zs-{data['profile']}-{data['target']}-{data['version']}"


def keyless_assets(directory, data, signed=False):
    files = (data["artifact"]["path"], *KEYLESS_METADATA, "SHA256SUMS")
    if signed:
        files += (SIGSTORE_BUNDLE,)
    expected = {}
    for name in files:
        path = regular(Path(directory) / name)
        require(
            path.stat().st_size < GITHUB_MAX_ASSET,
            f"GitHub release asset must be smaller than 2 GiB: {name}",
        )
        expected[name] = (path.stat().st_size, digest(path))
    return files, expected


def stage_keyless(args):
    require(
        os.environ.get("GOLDEN_APPLY") == "publish",
        "Set GOLDEN_APPLY=publish only after release approval",
    )
    directory = Path(args.directory).resolve()
    require(
        "#" not in str(directory),
        "GitHub release directory must not contain a label separator (#)",
    )
    data, _ = verify_keyless_unsigned(directory)
    require(
        data.get("hardening_baseline") == hardening_baseline(),
        "Prepare a release with verified ZSoftly baseline evidence before GitHub publication",
    )
    tag = keyless_tag(data)
    run(["git", "check-ref-format", f"refs/tags/{tag}"])
    files, expected = keyless_assets(directory, data)
    commit = data["source_commit"]
    require(
        github_api(f"commits/{commit}")["sha"] == commit,
        "Approved source commit is absent from GitHub",
    )
    releases = [item for item in github_list("releases") if item["tag_name"] == tag]
    require(len(releases) <= 1, "More than one GitHub release uses this tag")
    require(not github_tag(tag, commit), "A GitHub tag already exists for this version")
    if not releases:
        release = github_api(
            "releases",
            "-X",
            "POST",
            "-f",
            f"tag_name={tag}",
            "-f",
            f"target_commitish={commit}",
            "-f",
            f"name={tag}",
            "-f",
            "body=Verify the signed SHA256SUMS before importing the image.",
            "-F",
            "draft=true",
            "-f",
            "make_latest=false",
        )
    else:
        release = releases[0]
    require(
        release["draft"] is True and release["target_commitish"] == commit,
        "Existing GitHub release conflicts with the approved draft",
    )
    actual = github_release_assets(release["id"], expected)
    for name in files:
        if name not in actual:
            path = regular(directory / name)
            run(
                [
                    "gh",
                    "release",
                    "upload",
                    tag,
                    path,
                    "--repo",
                    f"github.com/{GITHUB_REPOSITORY}",
                ]
            )
    github_release_assets(release["id"], expected, complete=True)
    print(f"[OK] Verified keyless draft release {tag}")


def github_workflow_context():
    require(
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("GITHUB_REPOSITORY") == GITHUB_REPOSITORY
        and os.environ.get("GITHUB_REF") == "refs/heads/main"
        and os.environ.get("GITHUB_WORKFLOW_REF")
        == "zsoftly/zs-golden-images/.github/workflows/sign-golden-image.yml@refs/heads/main"
        and os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
        and os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
        "Keyless signing is restricted to the protected main GitHub Actions workflow",
    )


def candidate_run(provenance, commit):
    run_endpoint = f"actions/runs/{provenance['build_run_id']}"
    run_data = github_api(run_endpoint)
    path, _, workflow_ref = run_data.get("path", "").partition("@")
    require(
        run_data.get("conclusion") == "success"
        and run_data.get("head_sha") == commit
        and run_data.get("event") == "workflow_dispatch"
        and run_data.get("head_branch") == "main"
        and (run_data.get("head_repository") or {}).get("full_name")
        == GITHUB_REPOSITORY
        and path == ".github/workflows/build-candidate.yml"
        and workflow_ref in ("", "refs/heads/main"),
        "Linked candidate build run is not a successful build of the approved source commit",
    )
    jobs = github_api(f"{run_endpoint}/jobs?per_page=100")
    required = {"Preflight", "Build", "Inspect", "Smoke", "Candidate outcome"}
    require(
        jobs.get("total_count") == len(required)
        and {job["name"] for job in jobs["jobs"] if job.get("conclusion") == "success"}
        == required,
        "Linked candidate run did not pass every required stage",
    )


def verify_build_ancestry(build_commit, signing_commit):
    require(
        bool(re.fullmatch(r"[0-9a-f]{40}", signing_commit)),
        "Signing workflow must run from an exact commit",
    )
    if build_commit == signing_commit:
        return
    comparison = github_api(f"compare/{build_commit}...{signing_commit}")
    require(
        comparison.get("status") == "ahead"
        and comparison.get("merge_base_commit", {}).get("sha") == build_commit,
        "Approved image source must be an ancestor of the protected signing commit",
    )


def protected_main_commit(expected=None):
    branch = github_api("branches/main")
    commit = branch.get("commit", {}).get("sha")
    require(
        branch.get("protected") is True
        and isinstance(commit, str)
        and bool(re.fullmatch(r"[0-9a-f]{40}", commit)),
        "Signing requires protected main",
    )
    if expected is not None:
        require(
            commit == expected,
            "Protected main changed after the signing workflow was dispatched",
        )
    return commit


def release_approval_path(tag):
    return f"{RELEASE_APPROVAL_DIRECTORY}/{tag}.sha256"


def release_approval_signature_path(tag):
    return f"{release_approval_path(tag)}.asc"


def github_file(path, ref):
    contents = github_api(f"contents/{path}?ref={ref}")
    require(
        isinstance(contents, dict)
        and contents.get("type") == "file"
        and contents.get("encoding") == "base64"
        and isinstance(contents.get("content"), str),
        "Release approval record is missing or malformed",
    )
    try:
        return base64.b64decode(contents["content"].replace("\n", ""), validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError("Release approval record is not valid base64") from error


def configured_release_authorization_trust():
    return authorization_trust(
        SECURITY_AUTHORIZATION_FINGERPRINT,
        regular(SECURITY_AUTHORIZATION_KEY).read_text(),
    )


def verify_authorization_key_at_commit(commit):
    require(
        github_file(
            f"{RELEASE_APPROVAL_DIRECTORY}/security-authorization.asc", commit
        ) == snapshot(SECURITY_AUTHORIZATION_KEY),
        "Release authorization key differs from the protected signing commit",
    )


def verify_release_approval(
    tag, manifest_sha256, approval_pr, signing_commit, trusted_fingerprint, public_key
):
    require(
        isinstance(approval_pr, int) and approval_pr > 0,
        "Release approval pull request number must be positive",
    )
    require(
        bool(re.fullmatch(r"[0-9a-f]{64}", manifest_sha256)),
        "Release approval requires a lowercase SHA-256 manifest digest",
    )
    require(
        bool(re.fullmatch(r"[0-9a-f]{40}", signing_commit)),
        "Release approval requires an exact protected main commit",
    )
    approval = github_api(f"pulls/{approval_pr}")
    merge_commit = approval.get("merge_commit_sha")
    require(
        approval.get("state") == "closed"
        and approval.get("merged") is True
        and approval.get("base", {}).get("ref") == "main"
        and approval.get("base", {}).get("repo", {}).get("full_name")
        == GITHUB_REPOSITORY
        and approval.get("merged_by", {}).get("id") == GITHUB_RELEASE_APPROVER_ID
        and isinstance(merge_commit, str)
        and bool(re.fullmatch(r"[0-9a-f]{40}", merge_commit)),
        "Release approval must be merged to main by the authorized administrator",
    )
    path = release_approval_path(tag)
    signature_path = release_approval_signature_path(tag)
    files = github_list(f"pulls/{approval_pr}/files?per_page=100")
    require(
        approval.get("changed_files") == 2
        and len(files) == 2
        and {
            item.get("filename") for item in files
        } == {path, signature_path}
        and all(
            item.get("status") == "added" and "previous_filename" not in item
            for item in files
        ),
        "Release approval pull request must add only its manifest record and signature",
    )
    expected = f"{manifest_sha256}\n".encode()
    approval_record = github_file(path, merge_commit)
    approval_signature = github_file(signature_path, merge_commit)
    require(
        approval_record == expected
        and github_file(path, signing_commit) == approval_record
        and github_file(signature_path, signing_commit) == approval_signature,
        "Release approval record does not match the exact manifest digest",
    )
    verify_release_authorization(
        approval_record, approval_signature, trusted_fingerprint, public_key
    )
    verify_build_ancestry(merge_commit, signing_commit)


def verify_release_environment():
    environment_endpoint = f"environments/{RELEASE_ENVIRONMENT}"
    environment = github_api(environment_endpoint)
    policies = github_api(f"{environment_endpoint}/deployment-branch-policies")
    require(
        (environment.get("deployment_branch_policy") or {}).get(
            "custom_branch_policies"
        )
        is True
        and policies.get("total_count") == 1
        and policies["branch_policies"][0]["name"] == "main"
        and policies["branch_policies"][0].get("type", "branch") == "branch",
        "Signing environment must allow only the main branch",
    )
    require(
        not any(
            rule.get("type") == "required_reviewers"
            for rule in environment.get("protection_rules", [])
        ),
        "Signing environment must not require GitHub reviewers",
    )


def download_keyless_draft(tag, release_id, directory):
    assets = github_list(f"releases/{release_id}/assets")
    names = {item["name"] for item in assets}
    known = {"release.json", "sbom.cdx.json", "provenance.json", "SHA256SUMS"}
    require(
        known <= names and SIGSTORE_BUNDLE not in names,
        "Draft is missing unsigned keyless assets",
    )
    for name in sorted(known):
        run(
            [
                "gh",
                "release",
                "download",
                tag,
                "--pattern",
                name,
                "--dir",
                directory,
                "--repo",
                f"github.com/{GITHUB_REPOSITORY}",
            ]
        )
    metadata = load(Path(directory) / "release.json")
    item = metadata.get("artifact") if isinstance(metadata, dict) else None
    artifact = item.get("path") if isinstance(item, dict) else None
    require(
        isinstance(artifact, str)
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", artifact),
        "Invalid draft artifact name",
    )
    require(
        names == known | {artifact}, "Draft contains unexpected GitHub release assets"
    )
    run(
        [
            "gh",
            "release",
            "download",
            tag,
            "--pattern",
            artifact,
            "--dir",
            directory,
            "--repo",
            f"github.com/{GITHUB_REPOSITORY}",
        ]
    )
    return verify_keyless_unsigned(directory)


def sign_keyless_github(args):
    github_workflow_context()
    require(
        bool(
            re.fullmatch(
                r"zs-(?:debian-13|ubuntu-26\.04)-(?:cloudstack-kvm|proxmox-kvm|proxmox-lxc)-[0-9]{8}(?:-[a-z0-9][a-z0-9.-]{0,31})?",
                args.tag,
            )
        ),
        "Invalid release tag",
    )
    require(
        bool(re.fullmatch(r"[0-9a-f]{64}", args.manifest_sha256)),
        "Invalid manifest SHA256",
    )
    signing_commit = protected_main_commit(os.environ.get("GITHUB_SHA", ""))
    verify_release_environment()
    trusted_fingerprint, public_key = configured_release_authorization_trust()
    verify_authorization_key_at_commit(signing_commit)
    verify_release_approval(
        args.tag, args.manifest_sha256, args.approval_pr, signing_commit,
        trusted_fingerprint, public_key,
    )
    releases = [
        item for item in github_list("releases") if item["tag_name"] == args.tag
    ]
    require(len(releases) == 1, "Expected exactly one staged GitHub release")
    release = releases[0]
    require(
        release.get("draft") is True and type(release.get("id")) is int,
        "Release must be an existing draft",
    )
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        data, provenance = download_keyless_draft(args.tag, release["id"], directory)
        require(
            keyless_tag(data) == args.tag, "Draft tag does not match release metadata"
        )
        require(
            release.get("target_commitish") == data["source_commit"],
            "Draft target does not match approved source commit",
        )
        verify_build_ancestry(data["source_commit"], signing_commit)
        require(
            digest(directory / "SHA256SUMS") == args.manifest_sha256,
            "Requested manifest SHA256 does not match staged draft",
        )
        candidate_run(provenance, data["source_commit"])
        verify_release_environment()
        trusted_fingerprint, public_key = configured_release_authorization_trust()
        protected_main_commit(signing_commit)
        verify_authorization_key_at_commit(signing_commit)
        verify_release_approval(
            args.tag, args.manifest_sha256, args.approval_pr, signing_commit,
            trusted_fingerprint, public_key,
        )
        _, expected = keyless_assets(directory, data)
        github_release_assets(release["id"], expected, complete=True)
        bundle = directory / SIGSTORE_BUNDLE
        run(
            [
                "cosign",
                "sign-blob",
                directory / "SHA256SUMS",
                "--bundle",
                bundle,
                "--yes",
            ]
        )
        run(
            [
                "cosign",
                "verify-blob",
                directory / "SHA256SUMS",
                "--bundle",
                bundle,
                "--certificate-identity",
                SIGSTORE_IDENTITY,
                "--certificate-oidc-issuer",
                SIGSTORE_ISSUER,
            ]
        )
        run(
            [
                "gh",
                "release",
                "upload",
                args.tag,
                bundle,
                "--repo",
                f"github.com/{GITHUB_REPOSITORY}",
            ]
        )
        _, expected = keyless_assets(directory, data, signed=True)
        github_release_assets(release["id"], expected, complete=True)
    print(f"[OK] Keyless manifest signature uploaded for {args.tag}")


def inspect_keyless_github(args):
    require(
        bool(
            re.fullmatch(
                r"zs-(?:debian-13|ubuntu-26\.04)-(?:cloudstack-kvm|proxmox-kvm|proxmox-lxc)-[0-9]{8}(?:-[a-z0-9][a-z0-9.-]{0,31})?",
                args.tag,
            )
        ),
        "Invalid release tag",
    )
    require(
        bool(re.fullmatch(r"[0-9a-f]{64}", args.manifest_sha256)),
        "Invalid manifest SHA256",
    )
    signing_commit = protected_main_commit(os.environ.get("GITHUB_SHA", ""))
    verify_release_environment()
    trusted_fingerprint, public_key = configured_release_authorization_trust()
    verify_authorization_key_at_commit(signing_commit)
    verify_release_approval(
        args.tag, args.manifest_sha256, args.approval_pr, signing_commit,
        trusted_fingerprint, public_key,
    )
    releases = [
        item for item in github_list("releases") if item["tag_name"] == args.tag
    ]
    require(len(releases) == 1, "Expected exactly one staged GitHub release")
    release = releases[0]
    require(
        release.get("draft") is True and type(release.get("id")) is int,
        "Release must be an existing draft",
    )
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        data, provenance = download_keyless_draft(args.tag, release["id"], directory)
        require(
            keyless_tag(data) == args.tag, "Draft tag does not match release metadata"
        )
        require(
            release.get("target_commitish") == data["source_commit"],
            "Draft target does not match approved source commit",
        )
        verify_build_ancestry(data["source_commit"], signing_commit)
        require(
            digest(directory / "SHA256SUMS") == args.manifest_sha256,
            "Requested manifest SHA256 does not match staged draft",
        )
        candidate_run(provenance, data["source_commit"])
        _, expected = keyless_assets(directory, data)
        github_release_assets(release["id"], expected, complete=True)
    print(f"- Artifact SHA256: `{data['artifact']['sha256']}`")
    print(f"- Manifest SHA256: `{args.manifest_sha256}`")


def publish_keyless(args):
    require(
        os.environ.get("GOLDEN_APPLY") == "publish",
        "Set GOLDEN_APPLY=publish only after release approval",
    )
    directory = Path(args.directory).resolve()
    data, _ = verify_keyless_release(directory)
    require(
        data.get("hardening_baseline") == hardening_baseline(),
        "Historical CIS keyless bundles are verification-only and cannot be published",
    )
    tag = keyless_tag(data)
    signing_commit = protected_main_commit()
    verify_release_environment()
    trusted_fingerprint, public_key = configured_release_authorization_trust()
    verify_authorization_key_at_commit(signing_commit)
    verify_release_approval(
        tag, digest(directory / "SHA256SUMS"), args.approval_pr, signing_commit,
        trusted_fingerprint, public_key,
    )
    verify_build_ancestry(data["source_commit"], signing_commit)
    _, expected = keyless_assets(directory, data, signed=True)
    releases = [item for item in github_list("releases") if item["tag_name"] == tag]
    require(
        len(releases) == 1
        and releases[0].get("draft") is True
        and releases[0].get("target_commitish") == data["source_commit"],
        "Expected matching staged keyless draft",
    )
    try:
        settings = github_api("immutable-releases")
    except subprocess.CalledProcessError as error:
        raise ValueError(
            "Cannot verify GitHub immutable releases. Check the repository setting and admin read access."
        ) from error
    require(
        settings.get("enabled") is True,
        "Enable GitHub immutable releases before publishing",
    )
    github_tag(tag, data["source_commit"])
    release = releases[0]
    github_release_assets(release["id"], expected, complete=True)
    verify_release_environment()
    trusted_fingerprint, public_key = configured_release_authorization_trust()
    protected_main_commit(signing_commit)
    verify_authorization_key_at_commit(signing_commit)
    verify_release_approval(
        tag, digest(directory / "SHA256SUMS"), args.approval_pr, signing_commit,
        trusted_fingerprint, public_key,
    )
    published = github_api(
        f"releases/{release['id']}",
        "-X",
        "PATCH",
        "-F",
        "draft=false",
        "-f",
        "make_latest=false",
    )
    require(
        published.get("draft") is False and published.get("immutable") is True,
        "GitHub did not confirm immutable publication",
    )
    github_tag(tag, data["source_commit"], published=True)
    github_release_assets(release["id"], expected, complete=True)
    print(f"[OK] Published https://github.com/{GITHUB_REPOSITORY}/releases/tag/{tag}")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect", help="Offline artifact structure checks; not live acceptance")
    inspect.add_argument("candidate")
    check = commands.add_parser("check", help="Verify signed approval and bound acceptance evidence")
    prep = commands.add_parser(
        "prepare", help="Retired legacy GPG release preparation (verification only)"
    )
    keyless_prep = commands.add_parser(
        "prepare-keyless", help="Prepare an approved unsigned keyless release bundle"
    )
    for cmd in (check, prep, keyless_prep):
        cmd.add_argument("candidate")
        cmd.add_argument("approval")
        cmd.add_argument("approval_signature")
        cmd.add_argument("--reviewer", required=True)
    prep.add_argument("output")
    keyless_prep.add_argument("output")
    project_sbom = commands.add_parser(
        "project-sbom", help="Create a deterministic public CycloneDX SBOM"
    )
    project_sbom.add_argument("source")
    project_sbom.add_argument("output")
    project_sbom.add_argument("--expected-sha256")
    verify = commands.add_parser("verify", help="Verify a release before import, including rollback versions")
    verify_keyless_command = commands.add_parser(
        "verify-keyless", help="Verify a keyless release bundle before import"
    )
    pub = commands.add_parser(
        "publish", help="Retired legacy GPG object-storage publication"
    )
    github = commands.add_parser(
        "publish-github", help="Retired legacy GPG GitHub publication"
    )
    github.add_argument("--publish-draft", action="store_true", help="Publish a previously staged and verified draft")
    for cmd in (verify, pub, github):
        cmd.add_argument("directory")
    verify_keyless_command.add_argument("directory")
    pub.add_argument("destination")
    for cmd in (prep, verify, pub, github):
        cmd.add_argument("--signer", required=True)
    for cmd in (check, prep, keyless_prep, verify, pub, github):
        cmd.add_argument("--gpg-home", required=True)
    stage = commands.add_parser(
        "stage-keyless",
        help="Create or verify an immutable-intended keyless GitHub draft",
    )
    stage.add_argument("directory")
    publish_keyless_command = commands.add_parser(
        "publish-keyless", help="Publish a verified keyless GitHub draft"
    )
    publish_keyless_command.add_argument("directory")
    publish_keyless_command.add_argument("--approval-pr", required=True, type=int)
    for command in ("inspect-keyless-github", "sign-keyless-github"):
        keyless = commands.add_parser(
            command, help="Inspect or sign one staged keyless release manifest"
        )
        keyless.add_argument("tag")
        keyless.add_argument("manifest_sha256")
        keyless.add_argument("approval_pr", type=int)
    args = parser.parse_args()
    if args.command == "inspect":
        data, artifact = candidate(args.candidate)
        inspect_artifact(artifact, data["target"])
        print("[OK] Offline artifact structure passed; live acceptance still required")
    elif args.command == "check":
        approval(args.candidate, args.approval, args.approval_signature, args.reviewer, args.gpg_home)
        print("[OK] Signed approval and bound evidence verified")
    elif args.command == "prepare":
        prepare(args)
    elif args.command == "prepare-keyless":
        prepare_keyless(args)
    elif args.command == "project-sbom":
        _, sbom_sha256 = write_public_sbom(
            args.source, args.output, args.expected_sha256
        )
        print(sbom_sha256)
    elif args.command == "verify":
        verify_release(args.directory, args.signer, args.gpg_home)
        print("[OK] Release signature and checksums verified")
    elif args.command == "verify-keyless":
        verify_keyless_release(args.directory)
        print("[OK] Keyless release signature and checksums verified")
    elif args.command == "publish-github":
        publish_github(args)
    elif args.command == "stage-keyless":
        stage_keyless(args)
    elif args.command == "inspect-keyless-github":
        inspect_keyless_github(args)
    elif args.command == "sign-keyless-github":
        sign_keyless_github(args)
    elif args.command == "publish-keyless":
        publish_keyless(args)
    else:
        publish(args)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError,
            tarfile.TarError) as error:
        print(f"[FAIL] {error}", file=sys.stderr)
        sys.exit(1)
