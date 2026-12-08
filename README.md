# llmsec-dev

This project is the initial creation of a self-hosted LLM infrastructure.

## Core Objectives

**1. `infra-scan`** — Infrastructure & Configuration Audit
- Version detection for Ollama, vLLM, llama.cpp, LM Studio, Jan, LocalAI
- CVE mapping against detected versions (maintain up-to-date CVE feed)
- Auth posture check: is auth missing? Is API exposed beyond localhost?
- Port exposure audit: 11434, 8080, 8000, 1234 (LM Studio), 11435, etc.
- TLS check: plaintext inference API = flag
- Multi-node: scan all nodes in Tailscale/mesh from single invocation

**2. `model-verify`** — Model Integrity & Supply Chain
- SHA256 verification against known-good registries
- GGUF chat template scanner: detect hidden instructions / injected system prompts
- Provenance check: was this model pulled from official registry vs. unknown source?
- Registry metadata diff: compare local model against published manifest
- Alert on models appended with trailing bytes (nullifAI-class attack)

**3. `ssrf-probe`** — SSRF Exposure Testing (Read-Only Safe)
- Test `/api/pull` and `/api/push` for URL injection in `name` field
- Use safe loopback callback (no external OOB needed); check if server resolves non-registry URLs
- Document CVE-2026-5530 exploitability status

**4. `agent-audit`** — Agentic Workflow Security (Differentiator)
- Tool permission inventory: what tools does the running agent have access to? (file read/write, shell exec, browser, network)
- Privilege scope check: is shell execution available? Is it scoped or unrestricted?
- Inter-agent trust: are there other agents receiving/passing context? Warn on un-validated inter-agent messages
- Prompt injection surface check: does the agent ingest external content (files, web, emails) without sanitization?

**5. `config-harden`** — Automated Remediation
- Generate hardened config diff: recommended OLLAMA_HOST, systemd unit with restricted network namespace, firewall rules
- Reverse proxy config generator: nginx/caddy template with auth (basic auth or API key)
- Tailscale ACL suggestions for multi-node deployments

**6. `report`** — Compliance-Mapped Output
- OWASP LLM Top 10 2026 mapped findings
- HIPAA security rule mapping (§164.312 technical safeguards)
- SOC2 Trust Service Criteria mapping (CC6, CC7)
- Output formats: JSON, HTML, PDF, Markdown
- Executive summary + technical detail tiers



