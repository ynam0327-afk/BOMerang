"""Convert BOMerang's integrated dependency JSON into CycloneDX 1.6 JSON.

Input format:
    {"files": [...], "dependencies": [DependencyNode-as-dict, ...]}

This module deliberately does not perform dependency resolution or vulnerability
matching; it only converts the existing parser result.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import re
import uuid
from pathlib import Path
from typing import Any


SPEC_VERSION = "1.6"


def _purl_parts(purl: str) -> dict[str, str]:
    """Extract a best-effort name/version/group from a package URL."""
    match = re.match(r"^pkg:([^/]+)/(.+?)(?:@([^?#]+))?(?:[?#].*)?$", purl)
    if not match:
        return {}
    ecosystem, package_path, version = match.groups()
    package_path = package_path.split("?", 1)[0].split("#", 1)[0]
    parts = package_path.split("/")
    name = parts[-1]
    result = {"name": name, "ecosystem": ecosystem}
    if len(parts) > 1:
        result["group"] = "/".join(parts[:-1])
    if version:
        result["version"] = version
    return result


def _component(node: dict[str, Any]) -> dict[str, Any]:
    purl = node.get("purl")
    parts = _purl_parts(purl) if isinstance(purl, str) else {}
    name = node.get("name") or parts.get("name")
    if not name:
        raise ValueError(f"Dependency node has neither a name nor a usable PURL: {node!r}")

    component: dict[str, Any] = {
        "type": "library",
        "name": str(name),
    }
    # Use the package URL as a stable reference throughout components,
    # dependency edges, and vulnerability affects entries.
    if isinstance(purl, str) and purl:
        component["bom-ref"] = purl
    version = node.get("resolved_version") or parts.get("version")
    if version:
        component["version"] = str(version)
    group = node.get("group") or parts.get("group")
    if group:
        component["group"] = str(group)
    if purl:
        component["purl"] = purl

    # CycloneDX component scope is limited to required, optional, or excluded.
    source_scope = (node.get("scope") or "").lower()
    if "runtime" in node.get("scopes", []):
        source_scope = "runtime"
    if source_scope in {"test", "dev", "development", "provided", "optional"} or source_scope.startswith('optional:'):
        component["scope"] = "optional"
    elif source_scope in {"excluded"}:
        component["scope"] = "excluded"
    elif source_scope:
        component["scope"] = "required"

    properties = []
    # Preserve parser-specific metadata that CycloneDX does not represent
    # directly, including the original scope and optional-dependency fields.
    for key in ("ecosystem", "declared_version", "source_file", "depth",
                "parse_status", "error_message", "is_circular",
                "scope", "scopes", "optional", "optional_values",
                "version_status", "selection_policy", "version_evidence",
                "declarations", "requirement_contexts", "source_files", "declared_versions",
                "extras", "markers", "metadata_errors",
                "graph_resolution_status", "dependency_conflicts", "lock_source",
                "lock_validation_status", "active_in_graph", "activation_status", "edge_evidence", "dependency_kind", "lock_record"):
        prop = _property(key, node.get(key))
        if prop is not None and (node.get(key) != "" or isinstance(node.get(key), (list, dict))):
            properties.append(prop)
    if properties:
        component["properties"] = properties
    return component


def _load_nodes(dependency_result: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Accept integrated-parser output or the team's flat dependency JSON list."""
    if isinstance(dependency_result, list):
        return dependency_result, []
    if not isinstance(dependency_result, dict):
        raise TypeError("dependency_result must be a dictionary or a list")
    nodes = dependency_result.get("dependencies", [])
    files = dependency_result.get("files", [])
    if not isinstance(nodes, list):
        raise ValueError("'dependencies' must be a list")
    if not isinstance(files, list):
        raise ValueError("'files' must be a list")
    return nodes, [str(path) for path in files]


def _property(name: str, value: Any) -> dict[str, str] | None:
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    elif isinstance(value, bool):
        value = str(value).lower()
    else:
        value = str(value)
    return {"name": f"bomerang:{name}", "value": value}


def _severity(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    return normalized if normalized in {"critical", "high", "medium", "low", "info", "none"} else None


def _vulnerability_method(version: Any) -> str | None:
    return {"4.0": "CVSSv4", "3.1": "CVSSv31", "3.0": "CVSSv3", "2.0": "CVSSv2"}.get(str(version))


def _risk_packages(risk_result: dict[str, Any]) -> list[dict[str, Any]]:
    """Adapt normalized priority output without inventing missing CVSS scores."""
    if "results" not in risk_result:
        packages = risk_result.get("packages", [])
        if not isinstance(packages, list):
            raise ValueError("risk JSON 'packages' must be a list")
        return packages
    rows = risk_result["results"]
    if not isinstance(rows, list):
        raise ValueError("risk JSON 'results' must be a list")
    packages = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("package"), dict):
            raise ValueError("Each normalized result must contain a package object")
        findings = []
        vulnerabilities = row.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            raise ValueError("Normalized vulnerabilities must be a list")
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                raise ValueError("Each normalized vulnerability must be an object")
            risk = vulnerability.get("project_priority") or {}
            selected = risk.get("selected_cvss") or {}
            findings.append({
                "vulnerability_id": vulnerability.get("canonical_id") or vulnerability.get("id"),
                "aliases": vulnerability.get("all_ids") or vulnerability.get("cve_ids") or [],
                "cvss_score": selected.get("score"),
                "cvss_vector": selected.get("vector"),
                "cvss_version": selected.get("version"),
                "cvss_source": selected.get("source"),
                "priority_score": risk.get("priority_score"),
                "priority_status": risk.get("status"),
                "priority_reason": risk.get("reason"),
                "runtime_applicability": risk.get("runtime_applicability", vulnerability.get("runtime_applicability")),
                "match_status": risk.get("version_match", vulnerability.get("version_match")),
                "provisional": risk.get("provisional"),
                "lookup_status": row.get("lookup_status"),
            })
        packages.append({"purl": row["package"].get("purl"), "findings": findings})
    return packages


def _convert_vulnerabilities(risk_result: dict[str, Any] | None,
                             component_refs: set[str]) -> list[dict[str, Any]]:
    """Convert risk JSON findings and preserve BOMerang-specific risk metadata."""
    if risk_result is None:
        return []
    if not isinstance(risk_result, dict):
        raise TypeError("risk_result must be a dictionary")
    packages = _risk_packages(risk_result)

    vulnerabilities: dict[str, dict[str, Any]] = {}
    assessments_by_id = {}
    for package in packages:
        if not isinstance(package, dict):
            continue
        purl = package.get("purl")
        if not isinstance(purl, str) or not purl:
            continue
        for finding in package.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            vuln_id = finding.get("vulnerability_id")
            if not isinstance(vuln_id, str) or not vuln_id.strip():
                continue
            vuln = vulnerabilities.setdefault(vuln_id, {
                "id": vuln_id,
                "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{vuln_id}"},
                "affects": [],
                "properties": [],
            })
            if purl in component_refs and not any(a.get("ref") == purl for a in vuln["affects"]):
                vuln["affects"].append({"ref": purl})

            assessment = {**finding, "purl": purl,
                          "priority_status": finding.get("priority_status", finding.get("status"))}
            assessments = assessments_by_id.setdefault(vuln_id, [])
            if assessment not in assessments:
                assessments.append(assessment)

            score = finding.get("cvss_score")
            vector = finding.get("cvss_vector")
            version = finding.get("cvss_version")
            severity = _severity(finding.get("severity"))
            if score is not None or vector or severity:
                rating: dict[str, Any] = {"source": {"name": finding.get("cvss_source") or "CVSS"}}
                if isinstance(score, (int, float)):
                    rating["score"] = score
                if isinstance(vector, str) and vector:
                    rating["vector"] = vector
                method = _vulnerability_method(version)
                if method:
                    rating["method"] = method
                if severity:
                    rating["severity"] = severity
                # Keep distinct CVSS ratings if multiple records for one CVE differ.
                if rating not in vuln.setdefault("ratings", []):
                    vuln["ratings"].append(rating)

            aliases = finding.get("aliases") or []
            for alias in aliases:
                if isinstance(alias, str) and alias.startswith("GHSA-"):
                    advisory = {"url": f"https://github.com/advisories/{alias}"}
                    if advisory not in vuln.setdefault("advisories", []):
                        vuln["advisories"].append(advisory)

            # CycloneDX has no standard field for BOMerang's custom priority score
            # or review workflow, so preserve them explicitly as properties.
            for key in ("priority_score", "score_breakdown", "review_required",
                        "review_reasons", "exploit_conditions_status", "vendor_assessment",
                        "match_source", "match_status", "status", "cvss_assessment_type",
                        "cvss_source", "scope_unknown", "depth_unknown",
                        "priority_status", "priority_reason", "runtime_applicability",
                        "provisional", "lookup_status"):
                prop = _property(key, finding.get(key))
                if prop and prop not in vuln["properties"]:
                    vuln["properties"].append(prop)
            if finding.get("review_required") is True:
                vuln["properties"].append({"name": "bomerang:review_status", "value": "required"}) if not any(
                    p["name"] == "bomerang:review_status" for p in vuln["properties"]
                ) else None

    for identifier, assessments in assessments_by_id.items():
        vulnerabilities[identifier]["properties"].append(_property("package_assessments", assessments))
    return sorted(vulnerabilities.values(), key=lambda item: item["id"])


def convert_to_cyclonedx(
    integrated_result: Any,
    *,
    risk_result: dict[str, Any] | None = None,
    bom_name: str = "BOMerang SBOM",
    bom_version: int = 1,
    serial_number: str | None = None,
) -> dict[str, Any]:
    """Convert dependency JSON plus optional risk JSON into a CycloneDX 1.6 BOM.

    Dependency input can be integrated_parser output (dict) or the team's flat
    spring-exclusions.json list. Risk input is the team's spring-risk.json format.
    """
    nodes, source_files = _load_nodes(integrated_result)

    nodes_by_ref: dict[str, dict[str, Any]] = {}
    for node in nodes:
        if not isinstance(node, dict):
            raise ValueError("Each dependency must be a dictionary")
        purl = node.get("purl")
        if not isinstance(purl, str) or not purl:
            raise ValueError(f"Dependency node is missing a usable PURL: {node!r}")
        # Match integrated_parser's PURL-based deduplication behavior.
        if purl not in nodes_by_ref:
            nodes_by_ref[purl] = dict(node)
        else:
            existing_refs = nodes_by_ref[purl].get("dependencies") or []
            added_refs = node.get("dependencies") or []
            if not isinstance(existing_refs, list) or not isinstance(added_refs, list):
                raise ValueError(f"'dependencies' for {purl} must be a list")
            nodes_by_ref[purl]["dependencies"] = existing_refs + added_refs
            for key in ("declarations", "requirement_contexts", "source_files", "declared_versions",
                        "extras", "markers", "scopes", "metadata_errors"):
                if key in nodes_by_ref[purl] or key in node:
                    values = nodes_by_ref[purl].get(key, []) + node.get(key, [])
                    nodes_by_ref[purl][key] = list({json.dumps(v, sort_keys=True): v for v in values}.values())
            conflicts = nodes_by_ref[purl].get("dependency_conflicts", []) + node.get("dependency_conflicts", [])
            if conflicts:
                nodes_by_ref[purl]["dependency_conflicts"] = list({json.dumps(c, sort_keys=True): c for c in conflicts}.values())
                nodes_by_ref[purl]["graph_resolution_status"] = "dependency_conflict"

    components = [_component(node) for node in nodes_by_ref.values()]
    dependencies = []
    for purl, node in nodes_by_ref.items():
        refs = node.get("dependencies") or []
        if not isinstance(refs, list):
            raise ValueError(f"'dependencies' for {purl} must be a list")
        # CycloneDX references must resolve to components in this BOM. Do not
        # emit dangling references; parser output remains available as properties.
        depends_on = sorted({ref for ref in refs if isinstance(ref, str) and ref in nodes_by_ref})
        dependencies.append({"ref": purl, "dependsOn": depends_on})

    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial_number or f"urn:uuid:{uuid.uuid4()}",
        "version": bom_version,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).replace(
                microsecond=0
            ).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [{
                "type": "application",
                "name": "BOMerang",
                "version": "0.1.0",
            }]},
            "component": {
                "type": "application",
                "name": bom_name,
                "bom-ref": "urn:bomerang:project",
            },
            "properties": [
                {"name": "bomerang:source_file", "value": path}
                for path in source_files
            ] + ([
                {"name": "bomerang:risk_model_version", "value": str(risk_result["model_version"])}
            ] if risk_result and risk_result.get("model_version") is not None else []) + ([
                {"name": "bomerang:risk_generated_at", "value": str(risk_result["generated_at"])}
            ] if risk_result and risk_result.get("generated_at") is not None else []) + ([
                {"name": "bomerang:risk_coverage_note", "value": str(risk_result["coverage_note"])}
            ] if risk_result and risk_result.get("coverage_note") else []),
        },
        "components": components,
        "dependencies": dependencies,
    }
    if risk_result and risk_result.get("priority_model"):
        bom["metadata"]["properties"].append(_property("priority_model", risk_result["priority_model"]))
    vulnerabilities = _convert_vulnerabilities(risk_result, set(nodes_by_ref))
    if vulnerabilities:
        bom["vulnerabilities"] = vulnerabilities
    return bom


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Convert BOMerang integrated parser JSON to CycloneDX 1.6 JSON"
    )
    parser.add_argument("input", type=Path, help="integrated_parser JSON input")
    parser.add_argument("-o", "--output", type=Path, default=Path("bom.cdx.json"))
    parser.add_argument("--risk", type=Path, help="optional risk-analysis JSON (spring-risk.json format)")
    parser.add_argument("--name", default="BOMerang SBOM", help="project name in SBOM metadata")
    args = parser.parse_args()

    def load_json(path: Path) -> Any:
        # Teammate's dependency export is UTF-16; risk and integrated JSON are UTF-8.
        raw = path.read_bytes()
        for encoding in ("utf-8-sig", "utf-16"):
            try:
                return json.loads(raw.decode(encoding))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
        raise ValueError(f"Could not decode valid JSON from {path}")

    source = load_json(args.input)
    risk = load_json(args.risk) if args.risk else None
    bom = convert_to_cyclonedx(source, risk_result=risk, bom_name=args.name)
    with args.output.open("w", encoding="utf-8", newline="\n") as file:
        json.dump(bom, file, ensure_ascii=False, indent=2)
        file.write("\n")
    print(f"CycloneDX SBOM written to: {args.output}")


if __name__ == "__main__":
    main()
