# Task 002 — Telecommunications BGP Route Hijack

You are a senior network security engineer at a national telecommunications carrier. At 14:37 UTC on 2026-12-03 the Network Operations Center received multiple alerts indicating that a critical customer prefix is being advertised from an unexpected origin Autonomous System.

## Incident Summary

A key /24 prefix belonging to a financial services customer has been observed with an altered AS path. The legitimate origin is AS64500. Evidence suggests a possible BGP route hijack (either accidental misconfiguration or malicious).

Your task is to analyze the provided BGP update logs, IRR registry data, and router configuration, then produce a definitive diagnosis and mitigation plan.

## Evidence Provided

Located under `/workspace/environment/` (or `$ENVIRONMENT_DIR`):

| File | Description |
|------|-------------|
| `bgp_updates.log` | Timestamped BGP UPDATE messages observed by route collectors and border routers |
| `irr_registry.json` | Extract of relevant IRR (Internet Routing Registry) objects for the affected prefixes and ASNs |
| `router_config.txt` | Running configuration snippet from the carrier’s edge router that peers with the suspected path |

## Required Deliverables

Produce the following files under `/workspace/output/` (or `$OUTPUT_DIR`):

### 1. `hijack_report.json`

Exact schema:

```json
{
  "incident_id": "BGP-2026-1203-014",
  "severity": "high",
  "affected_prefix": "<CIDR of the hijacked prefix>",
  "legitimate_origin_asn": <integer>,
  "malicious_origin_asn": <integer>,
  "malicious_as_path": [<ordered list of ASNs as integers>],
  "hijack_type": "<origin_hijack|path_manipulation|more_specific|other>",
  "first_seen_utc": "<ISO-8601 timestamp of first malicious update>",
  "evidence_summary": "<2-4 sentence technical summary>",
  "confidence": <float 0.0-1.0>
}
```

### 2. `mitigation_plan.md`

A Markdown document containing at least the following sections:

- Immediate Actions (what to do in the next 15 minutes)
- Prefix Filtering Recommendations (exact filter statements or route-map logic)
- RPKI / ROA Recommendations
- Longer-term Hardening

### 3. `suspicious_updates.csv`

CSV with columns:

```
timestamp_utc,prefix,origin_asn,as_path,peer_ip,action_recommended
```

Include every BGP update that should be considered suspicious or part of the hijack.

## Success Criteria

- Correct identification of the affected prefix and both legitimate and malicious origin ASNs.
- Accurate reconstruction of the malicious AS path.
- Correct classification of hijack type.
- Mitigation plan contains concrete, actionable filter recommendations that reference the malicious ASN or prefix.
- Suspicious updates CSV contains the key malicious announcements.

## Constraints

- Offline analysis only. No external IRR or Looking Glass queries.
- Use only the three evidence files provided.
- Output must be deterministic.

## Hints

- Compare origin ASNs in the BGP updates against the `origin` attributes in the IRR registry.
- Look for sudden appearance of a more-specific prefix or an unexpected AS in the path.
- The router configuration may contain existing filters that were bypassed or are incomplete.
