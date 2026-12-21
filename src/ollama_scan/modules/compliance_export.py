"""
Module 7 — Compliance Export

Maps scan findings to regulatory framework controls.
Supported profiles and frameworks:
  general     → EU AI Act + NIST AI RMF  (default)
  healthcare  → EU AI Act + NIST AI RMF + HIPAA
  enterprise  → EU AI Act + NIST AI RMF + SOC2
  all         → EU AI Act + NIST AI RMF + HIPAA + SOC2
"""
from __future__ import annotations

# ---------------------------------------------------------------------------
# Framework control mappings
# Structure: {framework: {finding_key: {control_id, description, remediation}}}
# ---------------------------------------------------------------------------

# Control IDs checked against published text on 2026-12-20:
#   NIST AI RMF 1.0 Core         airc.nist.gov/airmf-resources/airmf/5-sec-core/
#   EU AI Act Art. 14 and 15     artificialintelligenceact.eu (reproduction, not EUR-Lex)
#   45 CFR 164.312 (2019 ed.)    govinfo.gov
#   AICPA Trust Services Crit.   AICPA-copyrighted 2020 copy hosted at arpio.io
# Which finding belongs under which control is this tool's interpretation.
FRAMEWORK_MAPS: dict[str, dict[str, dict[str, str]]] = {
    "EU AI Act": {
        "network_exposure": {
            "control_id": "Art. 15",
            "description": (
                "Accuracy, robustness, and cybersecurity — "
                "an inference API reachable beyond the local host widens the attack surface."
            ),
            "remediation": (
                "Bind Ollama to loopback on an internal port (OLLAMA_HOST=127.0.0.1:<internal-port>), bind the proxy to loopback too (Caddy: `bind 127.0.0.1 ::1`) unless exposure is intended, and expose only "
                "an authenticated reverse proxy; restrict the proxy port with a host firewall."
            ),
        },
        "auth_posture": {
            "control_id": "Art. 15",
            "description": (
                "Accuracy, robustness, and cybersecurity — unauthenticated API access "
                "is an unmitigated cybersecurity risk for the AI system."
            ),
            "remediation": (
                "Ollama has no built-in API key enforcement. Place a reverse proxy (Caddy, nginx) with bearer token or basic auth in front of Ollama, bind Ollama to loopback only (OLLAMA_HOST=http://127.0.0.1:<internal-port>), and bind the proxy itself to loopback (Caddy: `bind 127.0.0.1 ::1`) unless it is deliberately exposed with TLS."
            ),
        },
        "tls": {
            "control_id": "Art. 15",
            "description": (
                "Accuracy, robustness, and cybersecurity — "
                "unencrypted communications expose AI system data in transit."
            ),
            "remediation": (
                "Terminate TLS at a reverse proxy (nginx/caddy) in front of Ollama; "
                "enforce HTTPS-only connections."
            ),
        },
        "ssrf": {
            "control_id": "Art. 15",
            "description": (
                "Accuracy, robustness, and cybersecurity — "
                "SSRF allows internal network abuse and data exfiltration via the AI system."
            ),
            "remediation": (
                "Restrict Ollama network egress; block /api/pull from untrusted callers "
                "via firewall rules or authentication middleware."
            ),
        },
        "template_injection": {
            "control_id": "Art. 15",
            "description": (
                "Accuracy, robustness, and cybersecurity — injected chat templates can let a third party alter model outputs."
            ),
            "remediation": (
                "Validate model files and chat templates before deployment; "
                "restrict who can push/pull models to the registry."
            ),
        },
        "tool_schema": {
            "control_id": "Art. 14",
            "description": (
                "Human oversight — "
                "overly broad tool schemas reduce human control over AI actions and blast radius."
            ),
            "remediation": (
                "Scope tool schemas to minimum required permissions; "
                "conduct security review before every deployment."
            ),
        },
        "inter_agent_trust": {
            "control_id": "Art. 14",
            "description": (
                "Human oversight — "
                "implicit trust between agents bypasses human oversight mechanisms."
            ),
            "remediation": (
                "Implement per-agent authentication tokens and "
                "log all inter-agent calls for auditing."
            ),
        },
        "injection_surface": {
            "control_id": "Art. 15",
            "description": (
                "Accuracy, robustness, and cybersecurity — "
                "a large injection surface is an unmitigated cybersecurity risk that weakens AI system robustness."
            ),
            "remediation": (
                "Sanitize all user-supplied inputs before they reach the model context window; "
                "implement prompt injection detection."
            ),
        },
        "known_vulnerabilities": {
            "control_id": "Art. 15",
            "description": (
                "Accuracy, robustness, and cybersecurity — the server version has published vulnerabilities."
            ),
            "remediation": (
                "Check each advisory upstream and update Ollama to a release that resolves it."
            ),
        },
    },

    "NIST AI RMF": {
        "auth_posture": {
            "control_id": "MS.2.7",
            "description": (
                "Measure: AI system security and resilience are evaluated and documented — unauthenticated API access."
            ),
            "remediation": (
                "Define and enforce a formal access-control policy for all AI API endpoints; "
                "document the policy in your AI risk register."
            ),
        },
        "tls": {
            "control_id": "MS.2.7",
            "description": (
                "Measure: AI system security and resilience are evaluated and documented — plaintext transport."
            ),
            "remediation": (
                "Enable TLS 1.2+ on all AI API endpoints; "
                "document remediation in the risk treatment plan."
            ),
        },
        "ssrf": {
            "control_id": "MS.2.7",
            "description": (
                "Measure: AI system security and resilience are evaluated and documented — server-side request forgery."
            ),
            "remediation": (
                "Patch SSRF vectors by restricting model pull endpoints to "
                "authenticated admin users; apply network segmentation."
            ),
        },
        "template_injection": {
            "control_id": "MP.4.2",
            "description": (
                "Map: internal risk controls for AI system components, including third-party models, are identified and documented."
            ),
            "remediation": (
                "Verify model provenance; check chat template integrity before deployment; "
                "include in AI supply-chain risk assessment."
            ),
        },
        "tool_schema": {
            "control_id": "MS.2.7",
            "description": (
                "Measure: AI system security and resilience are evaluated and documented — overly permissive tool schemas."
            ),
            "remediation": (
                "Implement least-privilege tool schemas with explicit allow-lists; "
                "tie schemas to documented accountability roles."
            ),
        },
        "inter_agent_trust": {
            "control_id": "MS.2.7",
            "description": (
                "Measure: AI system security and resilience are evaluated and documented — implicit trust between agents."
            ),
            "remediation": (
                "Require explicit trust grants and maintain audit trails "
                "between all agent interactions."
            ),
        },
        "injection_surface": {
            "control_id": "MS.2.7",
            "description": (
                "Measure: AI system security and resilience are evaluated and documented — a broad prompt-injection surface."
            ),
            "remediation": (
                "Define and enforce an input sanitisation boundary; "
                "include injection risk in AI context documentation."
            ),
        },
        "known_vulnerabilities": {
            "control_id": "MS.2.7",
            "description": (
                "Measure: AI system security and resilience are evaluated and documented — published vulnerabilities in the server version."
            ),
            "remediation": (
                "Check each advisory upstream and update Ollama to a release that resolves it."
            ),
        },
    },

    "HIPAA": {
        "auth_posture": {
            "control_id": "§164.312(d)",
            "description": (
                "Person or Entity Authentication — "
                "PHI-adjacent AI systems must verify user identity before granting access."
            ),
            "remediation": (
                "Implement strong authentication (MFA) for all endpoints that could process PHI; "
                "enforce session timeouts. Note: a static bearer token at a reverse proxy is a "
                "single-factor shared secret and cannot by itself satisfy an MFA expectation — "
                "front the proxy with an SSO/OIDC or mTLS layer for that."
            ),
        },
        "tls": {
            "control_id": "§164.312(e)(1)",
            "description": (
                "Transmission Security — "
                "ePHI transmitted in cleartext is relevant to the HIPAA transmission security standard."
            ),
            "remediation": (
                "Enforce TLS 1.2+ for all data in transit; "
                "disable plaintext HTTP and legacy cipher suites."
            ),
        },
        "ssrf": {
            "control_id": "§164.312(a)(1)",
            "description": (
                "Access Control — "
                "SSRF can enable unauthorized access to PHI systems via the AI infrastructure."
            ),
            "remediation": (
                "Segment PHI systems from AI infrastructure; "
                "block SSRF attack vectors with network controls and input validation."
            ),
        },
        "tool_schema": {
            "control_id": "§164.312(a)(1)",
            "description": (
                "Access Control — "
                "overly broad tool schemas may grant AI access to PHI beyond minimum necessary."
            ),
            "remediation": (
                "Apply the minimum necessary principle to all AI tool schemas; "
                "review schemas as part of HIPAA access control review."
            ),
        },
        "inter_agent_trust": {
            "control_id": "§164.312(a)(1)",
            "description": (
                "Access Control — "
                "implicit inter-agent trust can propagate unauthorized PHI access laterally."
            ),
            "remediation": (
                "Authenticate and authorize every agent-to-agent request; "
                "log all PHI access patterns across agent boundaries."
            ),
        },
    },

    "SOC2": {
        "network_exposure": {
            "control_id": "CC6.6",
            "description": (
                "Logical access security measures against threats from outside system boundaries — "
                "an inference API reachable beyond the local host without verified access control."
            ),
            "remediation": (
                "Bind Ollama to loopback on an internal port and expose only an authenticated reverse proxy; "
                "restrict the proxy port with a host firewall."
            ),
        },
        "auth_posture": {
            "control_id": "CC6.1",
            "description": (
                "Logical and Physical Access Controls — "
                "unauthenticated access to AI endpoints is relevant to CC6.1 access control criteria."
            ),
            "remediation": (
                "Implement role-based access control and enforce least-privilege "
                "for all AI API endpoints."
            ),
        },
        "tls": {
            "control_id": "CC6.7",
            "description": (
                "Transmission and Disposal — "
                "data in transit without encryption is relevant to CC6.7 transmission security criteria."
            ),
            "remediation": (
                "Enable TLS on all API endpoints; configure HSTS; "
                "document encryption standards in SOC2 controls documentation."
            ),
        },
        "ssrf": {
            "control_id": "CC7.1",
            "description": (
                "System Operations — "
                "SSRF represents an exploitable system operation vulnerability under CC7.1."
            ),
            "remediation": (
                "Harden network egress controls; restrict which endpoints can initiate "
                "outbound connections; document in system operations runbook."
            ),
        },
        "template_injection": {
            "control_id": "CC8.1",
            "description": (
                "Change Management — "
                "injected templates represent an uncontrolled change to AI system behavior."
            ),
            "remediation": (
                "Establish a change management process for all model updates "
                "including mandatory chat template review."
            ),
        },
        "tool_schema": {
            "control_id": "CC6.3",
            "description": (
                "Role-Based Access — "
                "over-permissioned tool schemas are relevant to role-based access control principles."
            ),
            "remediation": (
                "Define tool access roles; ensure schemas match assigned role scope; "
                "review access on a periodic SOC2 cadence."
            ),
        },
        "inter_agent_trust": {
            "control_id": "CC6.3",
            "description": (
                "Role-Based Access — "
                "implicit agent trust bypasses role-based access control between system components."
            ),
            "remediation": (
                "Assign explicit roles to agents; enforce role-based trust relationships "
                "and log all cross-agent access."
            ),
        },
        "injection_surface": {
            "control_id": "CC7.1",
            "description": (
                "Detection and monitoring to identify susceptibilities to vulnerabilities — a large prompt-injection surface."
            ),
            "remediation": (
                "Scan AI inputs for injection attempts; implement automated detection; "
                "track injection surface as a vulnerability in your SOC2 risk register."
            ),
        },
        "known_vulnerabilities": {
            "control_id": "CC7.1",
            "description": (
                "Detection and monitoring to identify susceptibilities to newly discovered vulnerabilities."
            ),
            "remediation": (
                "Check each advisory upstream and update Ollama to a release that resolves it."
            ),
        },
    },
}

# ---------------------------------------------------------------------------
# Profile definitions — map profile name → list of frameworks to include
# ---------------------------------------------------------------------------

PROFILES: dict[str, list[str]] = {
    "general": ["EU AI Act", "NIST AI RMF"],
    "healthcare": ["EU AI Act", "NIST AI RMF", "HIPAA"],
    "enterprise": ["EU AI Act", "NIST AI RMF", "SOC2"],
    "all": ["EU AI Act", "NIST AI RMF", "HIPAA", "SOC2"],
}

# Statuses that trigger a compliance hit
TRIGGER_STATUSES: frozenset[str] = frozenset({"VULNERABLE", "WARN", "FAIL", "ERROR"})


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def run_compliance_export(findings: dict, profile: str = "general") -> dict:
    """
    Map flat findings dict to compliance framework controls.

    Args:
        findings: Flat dict ``{finding_key: status_string}``
                  e.g. ``{"auth_posture": "VULNERABLE", "tls": "WARN", ...}``
                  Only findings whose status is in TRIGGER_STATUSES produce hits.
        profile:  One of ``"general"``, ``"healthcare"``, ``"enterprise"``, ``"all"``.

    Returns:
        ``{framework_name: [{"finding", "status", "control_id", "description", "remediation"}]}``
    """
    profile_key = profile.lower()
    if profile_key not in PROFILES:
        raise ValueError(
            f"Unknown profile '{profile}'. Valid profiles: {list(PROFILES.keys())}"
        )

    frameworks = PROFILES[profile_key]
    result: dict[str, list[dict]] = {}

    for framework in frameworks:
        fw_map = FRAMEWORK_MAPS.get(framework, {})
        hits: list[dict] = []
        for finding_key, status in findings.items():
            if str(status).upper() not in TRIGGER_STATUSES:
                continue
            if finding_key in fw_map:
                ctrl = fw_map[finding_key]
                hits.append(
                    {
                        "finding": finding_key,
                        "status": str(status).upper(),
                        "control_id": ctrl["control_id"],
                        "description": ctrl["description"],
                        "remediation": ctrl["remediation"],
                    }
                )
        result[framework] = hits

    return result


def not_assessed_findings(findings: dict, profile: str = "general") -> list[dict]:
    """
    Findings whose status is NOT_ASSESSED, with the controls they would map to
    in the profile. They are listed explicitly so an empty "triggered
    controls" list is never read as "compliant".
    """
    frameworks = PROFILES.get(profile.lower(), [])
    out: list[dict] = []
    for finding_key, status in findings.items():
        if str(status).upper() not in ("NOT_ASSESSED", "UNVERIFIED"):
            continue
        controls = [
            {"framework": fw, "control_id": FRAMEWORK_MAPS[fw][finding_key]["control_id"]}
            for fw in frameworks
            if finding_key in FRAMEWORK_MAPS.get(fw, {})
        ]
        item = {"finding": finding_key, "controls": controls}
        if str(status).upper() == "UNVERIFIED":
            item["reason"] = "applicability unverified"
        out.append(item)
    return out


def unmapped_findings(findings: dict, profile: str = "general") -> dict[str, list[str]]:
    """Triggered findings that a framework in the profile has no control for."""
    out = {}
    for framework in PROFILES.get(profile.lower(), []):
        missing = [
            key for key, status in findings.items()
            if str(status).upper() in TRIGGER_STATUSES and key not in FRAMEWORK_MAPS.get(framework, {})
        ]
        if missing:
            out[framework] = missing
    return out


def render_compliance_markdown(
    result: dict, not_assessed: list[dict] | None = None, unmapped: dict[str, list[str]] | None = None,
) -> str:
    """
    Format compliance export result as a Markdown section with per-framework tables.

    Args:
        result: Return value of :func:`run_compliance_export`.

    Returns:
        Multi-line Markdown string.
    """
    if not result:
        return ""

    lines = [
        "## Compliance Framework Mapping",
        "",
        "Relevance only, not a compliance determination. EU AI Act Art. 14 and 15 apply to high-risk AI systems.",
        "",
    ]

    for framework, hits in result.items():
        lines.append(f"### {framework}")
        lines.append("")
        missing = (unmapped or {}).get(framework)
        if missing:
            lines += [f"No control mapping in {framework}: " + ", ".join(f"`{key}`" for key in missing), ""]

        if not hits:
            if missing:
                continue
            lines.append(
                "_No triggered controls among the findings that were assessed._"
                if not_assessed else "_No triggered controls for this profile._"
            )
            lines.append("")
            continue

        lines.append("| Finding | Status | Control ID | Description |")
        lines.append("|---------|--------|------------|-------------|")
        for h in hits:
            desc = h["description"]
            desc_short = (desc[:78] + "…") if len(desc) > 80 else desc
            lines.append(
                f"| `{h['finding']}` | {h['status']} | {h['control_id']} | {desc_short} |"
            )
        lines.append("")

        lines.append("**Remediations:**")
        lines.append("")
        for h in hits:
            lines.append(
                f"- **{h['control_id']}** (`{h['finding']}`): {h['remediation']}"
            )
        lines.append("")

    if not_assessed:
        lines += [
            "### Not assessed",
            "",
            "These checks could not be run against the target, so the absence of triggered "
            "controls above does **not** indicate compliance for them:",
            "",
        ]
        for item in not_assessed:
            ctrls = ", ".join(f"{c['framework']} {c['control_id']}" for c in item["controls"]) or "no control mapping"
            note = f" ({item['reason']})" if item.get("reason") else ""
            lines.append(f"- `{item['finding']}`{note} — {ctrls}")
        lines.append("")

    return "\n".join(lines)


def render_compliance_json(
    result: dict, not_assessed: list[dict] | None = None, unmapped: dict[str, list[str]] | None = None,
) -> dict:
    """
    Return a structured dict for JSON output embedding.

    Args:
        result: Return value of :func:`run_compliance_export`.

    Returns:
        Dict with ``compliance_mapping``, ``framework_count``, ``total_hits``.
    """
    out = {
        "compliance_mapping": result,
        "framework_count": len(result),
        "total_hits": sum(len(hits) for hits in result.values()),
    }
    if not_assessed:
        out["not_assessed"] = not_assessed
    if unmapped:
        out["unmapped"] = unmapped
    return out
