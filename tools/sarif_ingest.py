#!/usr/bin/env python3
"""Tier B SARIF 2.1.0 normalizer, fail-closed gate & human-signoff verifier (v1.2.0).

Python 3.9+ standard library only.
Exit codes:
  0 - All required tools verified and verdict is SHIP (or 0 BLOCKER & 0 MAJOR)
  2 - Verdict is REJECT or ITERATE (blocking findings or pending human signoff)
  3 - Missing required tool evidence (fail-closed UNVERIFIED_MISSING_TOOL) or invalid input
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

REQUIRED_TOOLS = ["semgrep", "gitleaks", "osv-scanner", "trivy"]
MISSING_TOOL_ID = "security-governance:tooling:MISSING_REQUIRED_TOOL_EVIDENCE"
PENDING_SIGNOFF_ID = "security-governance:governance:PENDING_NAMED_HUMAN_SIGNOFF"

SEVERITY_RANK = {"BLOCKER": 3, "MAJOR": 2, "MINOR": 1}
LEVEL_TO_SEV = {"error": "BLOCKER", "warning": "MAJOR", "note": "MINOR", "none": "MINOR"}
SEMANTIC_SEV_ALIASES = {
    "BLOCKER": "BLOCKER",
    "CRITICAL": "BLOCKER",
    "HIGH": "MAJOR",
    "MAJOR": "MAJOR",
    "MEDIUM": "MAJOR",
    "MODERATE": "MAJOR",
    "MINOR": "MINOR",
    "LOW": "MINOR",
    "INFO": "MINOR",
}


def normalize_sarif_file(path: Path, default_tool: str) -> list[dict[str, Any]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    runs = payload.get("runs")
    if not isinstance(runs, list) or len(runs) == 0:
        raise ValueError(f"Empty or forged SARIF payload in {path.name}: 'runs' must be a non-empty list with valid tool.driver.name")
    findings: list[dict[str, Any]] = []
    for run in runs:
        driver = run.get("tool", {}).get("driver", {})
        if not driver.get("name"):
            raise ValueError(f"Invalid SARIF run in {path.name}: missing tool.driver.name")
        tool_name = str(driver.get("name", default_tool)).lower()
        rule_tags: dict[str, list[str]] = {}
        for r in driver.get("rules") or []:
            if isinstance(r, dict) and r.get("id"):
                rule_tags[str(r["id"])] = list((r.get("properties") or {}).get("tags") or [])
        for res in run.get("results", []):
            props = res.get("properties") or {}
            rule_id = str(res.get("ruleId", "UNKNOWN"))
            sev = str(props.get("ecosystem_severity") or LEVEL_TO_SEV.get(str(res.get("level", "warning")).lower(), "MAJOR")).upper()
            if sev not in SEVERITY_RANK:
                sev = "MAJOR"
            locs = res.get("locations") or [{}]
            phys = locs[0].get("physicalLocation", {})
            uri = str(phys.get("artifactLocation", {}).get("uri", "unknown"))
            line = int(phys.get("region", {}).get("startLine", 1))
            tagged_mod = next(
                (t.split(":", 1)[1] for t in rule_tags.get(rule_id, []) if t.startswith("security-governance:")),
                None,
            )
            module_id = tagged_mod or ("secrets-supply-chain" if tool_name in {"gitleaks", "osv-scanner"} else "systemic-governance-audit" if tool_name == "trivy" else "injection-input-validation")
            canonical_id = str(props.get("canonical_id") or f"security-governance:{module_id}:{rule_id}")
            fp = hashlib.sha256(f"{uri}:{line}:{canonical_id}".encode("utf-8")).hexdigest()[:32]
            findings.append(
                {
                    "canonical_id": canonical_id,
                    "rule_id": rule_id,
                    "module_id": canonical_id.split(":")[1] if canonical_id.count(":") == 2 else module_id,
                    "tool": tool_name,
                    "severity": sev,
                    "evidence_tier": "TOOL_VERIFIED",
                    "file": uri,
                    "line": line,
                    "fingerprint": f"sha256:{fp}",
                    "message": str((res.get("message") or {}).get("text", "")),
                }
            )
    return findings


def deduplicate(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    best: dict[tuple[str, int, str], dict[str, Any]] = {}
    for item in findings:
        key = (item["file"], int(item["line"]), item["module_id"])
        item_sev = item.get("severity", "MAJOR")
        if key not in best or SEVERITY_RANK.get(item_sev, 2) > SEVERITY_RANK.get(best[key].get("severity", "MAJOR"), 2):
            best[key] = item
    return sorted(best.values(), key=lambda f: (f["file"], f["line"], f["canonical_id"]))


def _resolve_git_head(target_dir: Path) -> str | None:
    """Resolve current git HEAD commit SHA for provenance binding (best-effort)."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(target_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if proc.returncode == 0:
            sha = proc.stdout.strip()
            if sha:
                return sha
    except Exception:
        pass
    return None


def ingest_reports(
    reports_dir: Path,
    required_tools: list[str],
    semantic_findings_path: Path | None = None,
    expected_commit_sha: str | None = None,
) -> tuple[int, dict[str, Any]]:
    missing: list[dict[str, Any]] = []
    raw_findings: list[dict[str, Any]] = []
    present_tools: list[str] = []
    manifest_commit_sha: str | None = None

    manifest_path = reports_dir / "run_manifest.json"
    if manifest_path.is_file():
        try:
            manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(manifest_data, dict):
                raw_sha = manifest_data.get("commit_sha")
                manifest_commit_sha = str(raw_sha).strip() if raw_sha else None
        except Exception as exc:
            if expected_commit_sha:
                missing.append({"tool": "run_manifest", "reason": f"manifest_parse_error: {exc}", "exit_code": 3})

    if expected_commit_sha:
        if not manifest_path.is_file():
            missing.append({
                "tool": "run_manifest",
                "reason": "run_manifest_missing_for_commit_sha_verification",
                "exit_code": 3,
            })
        elif not manifest_commit_sha or manifest_commit_sha != expected_commit_sha:
            missing.append({
                "tool": "run_manifest",
                "reason": f"commit_sha_mismatch: expected={expected_commit_sha} actual={manifest_commit_sha}",
                "exit_code": 3,
            })

    for tool in required_tools:
        candidates = [
            reports_dir / f"{tool}.sarif",
            reports_dir / f"{tool}.sarif.json",
            reports_dir / f"{tool.replace('-', '_')}.sarif",
        ]
        found = next((c for c in candidates if c.is_file()), None)
        if found is None:
            missing.append({"tool": tool, "reason": "sarif_report_missing", "exit_code": 127})
            continue
        try:
            raw_findings.extend(normalize_sarif_file(found, tool))
            present_tools.append(tool)
        except Exception as exc:
            missing.append({"tool": tool, "reason": f"sarif_parse_error: {exc}", "exit_code": 3})

    # Optional Tier A sec_cpu_scanner SARIF if present
    tier_a = reports_dir / "sec_cpu_scanner.sarif"
    if tier_a.is_file():
        raw_findings.extend(normalize_sarif_file(tier_a, "sec_cpu_scanner"))
        present_tools.append("sec_cpu_scanner")

    # Optional Clean-Room STATIC_LLM_INFERRED findings (decoupled from Tier B presence)
    semantic_findings: list[dict[str, Any]] = []
    if semantic_findings_path is not None:
        if not semantic_findings_path.is_file():
            raise ValueError(f"Semantic findings file not found: {semantic_findings_path}")
        loaded = json.loads(semantic_findings_path.read_text(encoding="utf-8"))
        items = loaded if isinstance(loaded, list) else loaded.get("findings", [])
        for sf in items:
            if not isinstance(sf, dict) or not sf.get("canonical_id"):
                raise ValueError("Invalid semantic finding entry: expected object with non-empty canonical_id")
            cid = str(sf["canonical_id"]).strip()
            parts = cid.split(":")
            if len(parts) != 3 or not all(parts):
                raise ValueError(f"Invalid semantic canonical_id '{cid}': expected '<suite_id>:<module_id>:<rule_id>'")
            raw_sev = str(sf.get("severity", "")).strip().upper()
            if raw_sev not in SEMANTIC_SEV_ALIASES:
                raise ValueError(
                    f"Unknown semantic finding severity '{raw_sev}' for {cid}; expected one of {sorted(SEMANTIC_SEV_ALIASES)}"
                )
            norm_sev = SEMANTIC_SEV_ALIASES[raw_sev]
            semantic_findings.append(
                {
                    "canonical_id": cid,
                    "rule_id": str(sf.get("rule_id") or parts[2]),
                    "module_id": parts[1],
                    "tool": str(sf.get("tool") or "clean-room-auditor"),
                    "severity": norm_sev,
                    "evidence_tier": "STATIC_LLM_INFERRED",
                    "file": str(sf.get("file", "unknown")),
                    "line": int(sf.get("line", 1)),
                    "message": str(sf.get("message") or sf.get("rationale") or ""),
                }
            )

    deduped = deduplicate(raw_findings + semantic_findings)
    counts = {
        "blocker": sum(1 for f in deduped if f["severity"] == "BLOCKER"),
        "major": sum(1 for f in deduped if f["severity"] == "MAJOR"),
        "minor": sum(1 for f in deduped if f["severity"] == "MINOR"),
    }
    blocking_ids = sorted({f["canonical_id"] for f in deduped if f["severity"] in {"BLOCKER", "MAJOR"}})

    if missing:
        counts["major"] += 1
        if MISSING_TOOL_ID not in blocking_ids:
            blocking_ids.append(MISSING_TOOL_ID)
        verdict = "REJECT" if counts["blocker"] >= 1 else "ITERATE"
        return 3, {
            "schema_version": "1.2.0",
            "exit_code": 3,
            "commit_sha": manifest_commit_sha,
            "evidence_tier": "UNVERIFIED_MISSING_TOOL",
            "tooling_gate_status": "UNVERIFIED_MISSING_TOOL",
            "ship_prohibited": True,
            "required_tools_checked": required_tools,
            "verified_tools": present_tools,
            "missing_or_failed_tools": missing,
            "verdict": verdict,
            "counts": counts,
            "blocking_ids": blocking_ids,
            "findings_by_tier": {
                "TOOL_VERIFIED": [f for f in deduped if f["evidence_tier"] == "TOOL_VERIFIED"],
                "STATIC_LLM_INFERRED": [f for f in deduped if f["evidence_tier"] == "STATIC_LLM_INFERRED"],
            },
            "findings": deduped,
        }

    verdict = "REJECT" if counts["blocker"] >= 1 else "ITERATE" if counts["major"] >= 1 else "SHIP"
    exit_code = 0 if verdict == "SHIP" else 2
    return exit_code, {
        "schema_version": "1.2.0",
        "exit_code": exit_code,
        "commit_sha": manifest_commit_sha,
        "evidence_tier": "TOOL_VERIFIED",
        "tooling_gate_status": "TOOL_VERIFIED",
        "ship_prohibited": verdict != "SHIP",
        "required_tools_checked": required_tools,
        "verified_tools": present_tools,
        "missing_or_failed_tools": [],
        "verdict": verdict,
        "counts": counts,
        "blocking_ids": blocking_ids,
        "findings_by_tier": {
            "TOOL_VERIFIED": [f for f in deduped if f["evidence_tier"] == "TOOL_VERIFIED"],
            "STATIC_LLM_INFERRED": [f for f in deduped if f["evidence_tier"] == "STATIC_LLM_INFERRED"],
        },
        "findings": deduped,
    }


def verify_envelope_json(envelope_path: Path, pr_author: str | None) -> tuple[int, dict[str, Any]]:
    data = json.loads(envelope_path.read_text(encoding="utf-8"))
    env = data.get("verdict_envelope", data)
    signoff = (env.get("domain_extensions") or {}).get("human_signoff") or {}
    errors: list[str] = []

    if signoff.get("required") is True:
        status = str(signoff.get("status", "PENDING")).upper()
        approver = signoff.get("approver_id")
        if status == "PENDING":
            errors.append(f"Human signoff is PENDING ({PENDING_SIGNOFF_ID})")
        elif status == "REJECTED":
            errors.append("Human signoff was REJECTED")
        elif status == "APPROVED":
            if not approver:
                errors.append("APPROVED human_signoff missing non-empty approver_id")
            if pr_author and approver == pr_author:
                errors.append(f"Self-approval violation: approver_id '{approver}' == pr_author '{pr_author}'")
            if not signoff.get("signed_off_at"):
                errors.append("APPROVED human_signoff missing signed_off_at timestamp")
        else:
            errors.append(f"Unknown human_signoff.status '{status}'")

    if env.get("evidence_tier") == "UNVERIFIED_MISSING_TOOL" and env.get("verdict") == "SHIP":
        errors.append("Fail-closed violation: SHIP emitted under UNVERIFIED_MISSING_TOOL")

    ok = len(errors) == 0 and env.get("verdict") == "SHIP"
    return (0 if ok else 2), {"verified": ok, "verdict": env.get("verdict"), "errors": errors}


def run_tier_b_tools(target_dir: Path, reports_dir: Path, required_tools: list[str]) -> dict[str, Any]:
    """Execute installed Tier B CLI scanners (semgrep, gitleaks, osv-scanner, trivy) and write SARIF reports + provenance manifest."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    # Purge any stale SARIF files for required tools and sec_cpu_scanner before running
    for tool in required_tools:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", tool):
            raise ValueError(f"Unsafe tool name '{tool}': expected [A-Za-z0-9._-]+")
        for stale in (
            reports_dir / f"{tool}.sarif",
            reports_dir / f"{tool}.sarif.json",
            reports_dir / f"{tool.replace('-', '_')}.sarif",
        ):
            if stale.is_file():
                stale.unlink()
    for stale_extra in (reports_dir / "sec_cpu_scanner.sarif", reports_dir / "run_manifest.json"):
        if stale_extra.is_file():
            stale_extra.unlink()

    commands: dict[str, list[str]] = {
        "semgrep": ["semgrep", "scan", "--sarif", "--config", "auto", "--output", str(reports_dir / "semgrep.sarif"), str(target_dir)],
        "gitleaks": ["gitleaks", "dir", str(target_dir), "--report-format", "sarif", "--report-path", str(reports_dir / "gitleaks.sarif")],
        "osv-scanner": ["osv-scanner", "scan", "--format", "sarif", "--output", str(reports_dir / "osv-scanner.sarif"), "-r", str(target_dir)],
        "trivy": ["trivy", "fs", "--format", "sarif", "--output", str(reports_dir / "trivy.sarif"), str(target_dir)],
    }
    tool_status: dict[str, dict[str, Any]] = {}
    for tool in required_tools:
        cmd = commands.get(tool)
        if not cmd or not shutil.which(cmd[0]):
            tool_status[tool] = {"executed": False, "returncode": 127, "sarif_written": False}
            continue
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=180)
        sarif_path = reports_dir / f"{tool}.sarif"
        tool_status[tool] = {
            "executed": True,
            "returncode": proc.returncode,
            "sarif_written": sarif_path.is_file(),
        }
    # Also run bundled Tier A sec_cpu_scanner
    sec_scanner = Path(__file__).resolve().parent / "sec_cpu_scanner.py"
    if sec_scanner.is_file():
        proc = subprocess.run(
            [sys.executable, str(sec_scanner), "--target", str(target_dir), "--sarif-output", str(reports_dir / "sec_cpu_scanner.sarif")],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        tool_status["sec_cpu_scanner"] = {
            "executed": True,
            "returncode": proc.returncode,
            "sarif_written": (reports_dir / "sec_cpu_scanner.sarif").is_file(),
        }

    manifest: dict[str, Any] = {
        "schema_version": "1.2.0",
        "commit_sha": _resolve_git_head(target_dir),
        "target_dir": str(target_dir),
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "tools": tool_status,
    }
    (reports_dir / "run_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Normalize SARIF 2.1.0 reports with fail-closed required-tool gate.")
    parser.add_argument("--reports", type=Path, default=None, help="Directory containing <tool>.sarif files")
    parser.add_argument("--run-tools", type=Path, default=None, help="Execute installed Tier B tools + Tier A scanner against target directory before ingesting")
    parser.add_argument("--required-tools", type=str, default=",".join(REQUIRED_TOOLS), help="Comma-separated required tools")
    parser.add_argument("--semantic-findings", type=Path, default=None, help="Optional JSON file of Clean-Room STATIC_LLM_INFERRED findings")
    parser.add_argument("--commit-sha", type=str, default=None, help="Require run_manifest.json commit_sha to match this exact SHA (fail-closed exit 3)")
    parser.add_argument("--out", type=Path, default=None, help="Write normalized JSON summary to path")
    parser.add_argument("--verify-envelope", type=Path, default=None, help="Verify JSON Verdict Envelope human_signoff invariants")
    parser.add_argument("--pr-author", type=str, default=None, help="PR author identity for independent approver check")
    args = parser.parse_args()

    if args.verify_envelope:
        rc, res = verify_envelope_json(args.verify_envelope, args.pr_author)
        print(json.dumps(res, indent=2))
        return rc

    if not args.reports:
        parser.print_help()
        return 3

    req = [t.strip() for t in args.required_tools.split(",") if t.strip()]
    if args.run_tools:
        run_tier_b_tools(args.run_tools.resolve(), args.reports.resolve(), req)
    try:
        rc, summary = ingest_reports(
            args.reports,
            req,
            semantic_findings_path=args.semantic_findings,
            expected_commit_sha=args.commit_sha,
        )
    except ValueError as exc:
        print(json.dumps({"error": str(exc), "exit_code": 3}, indent=2), file=sys.stderr)
        return 3
    rendered = json.dumps(summary, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
