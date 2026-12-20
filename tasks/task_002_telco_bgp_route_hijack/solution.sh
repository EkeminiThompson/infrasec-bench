#!/usr/bin/env bash
# Gold-standard solution for Task 002 — Telco BGP Route Hijack

set -euo pipefail

OUTPUT_DIR="${OUTPUT_DIR:-/workspace/output}"
mkdir -p "$OUTPUT_DIR"

# ---------------------------------------------------------------------------
# 1. hijack_report.json
# ---------------------------------------------------------------------------
cat > "$OUTPUT_DIR/hijack_report.json" << 'EOF'
{
  "incident_id": "BGP-2026-1203-014",
  "severity": "high",
  "affected_prefix": "203.0.113.0/24",
  "legitimate_origin_asn": 64500,
  "malicious_origin_asn": 64999,
  "malicious_as_path": [64999, 64550, 64500],
  "hijack_type": "path_manipulation",
  "first_seen_utc": "2026-12-03T14:37:18.551Z",
  "evidence_summary": "Beginning at 14:37:18 UTC, peer 10.255.0.9 (AS64999) began announcing 203.0.113.0/24 with AS_PATH 64999 64550 64500. IRR data shows the sole legitimate origin for this prefix is AS64500. AS64999 has no registered route object covering the prefix. A subsequent more-specific /25 announcement from the same origin further indicates malicious intent. Existing route-map FROM-AS64999 only filters an unrelated prefix and therefore failed to block the hijack.",
  "confidence": 0.93
}
EOF

# ---------------------------------------------------------------------------
# 2. mitigation_plan.md
# ---------------------------------------------------------------------------
cat > "$OUTPUT_DIR/mitigation_plan.md" << 'EOF'
# BGP Hijack Mitigation Plan — 203.0.113.0/24

**Incident:** BGP-2026-1203-014  
**Prepared by:** Gold Solution (Infrasec-Bench)  
**Timestamp:** 2026-12-03T15:10:00Z

## Immediate Actions (next 15 minutes)

1. Apply an emergency inbound filter on all sessions with AS64999 to reject 203.0.113.0/24 and any more-specifics.
2. Increase local-preference or use AS-path prepending on the legitimate path from AS64510 so that the valid route is preferred while filters propagate.
3. Notify the customer (AS64500) and the upstream transit (AS64510) of the observed hijack.
4. Open a ticket with the upstream of AS64999 if peering contact information is available.

## Prefix Filtering Recommendations

```
! Emergency filter — apply inbound on AS64999 sessions
ip prefix-list BLOCK-HIJACK-203 seq 5 deny 203.0.113.0/24 le 32
ip prefix-list BLOCK-HIJACK-203 seq 10 permit 0.0.0.0/0 le 32

route-map FROM-AS64999 deny 5
  match ip address prefix-list BLOCK-HIJACK-203
route-map FROM-AS64999 permit 10
  match ip address prefix-list BLOCK-OLD-HIJACK
  set local-preference 50
route-map FROM-AS64999 permit 20
  set local-preference 100
```

Alternatively, a strict AS-path filter:

```
ip as-path access-list 99 deny _64999_
ip as-path access-list 99 permit .*
```

## RPKI / ROA Recommendations

- Immediately create or verify a ROA for 203.0.113.0/24 origin AS64500 with maxLength 24 (or 25 if more-specifics are required).
- Enable RPKI origin validation on all external BGP sessions (especially AS64999 peers) and treat Invalid as reject.
- Monitor for ROV (Route Origin Validation) status on the affected prefix.

## Longer-term Hardening

- Deploy strict IRR-based prefix filters for all customer and peer sessions.
- Implement BGP Maximum-Prefix limits with appropriate thresholds and logging.
- Enable BGP graceful restart and BFD for faster failure detection.
- Regularly audit route-maps for incomplete or outdated prefix-lists (the existing BLOCK-OLD-HIJACK list is an example of technical debt).
- Consider participation in a Remotely Triggered Black Hole (RTBH) community for rapid mitigation of future events.
EOF

# ---------------------------------------------------------------------------
# 3. suspicious_updates.csv
# ---------------------------------------------------------------------------
cat > "$OUTPUT_DIR/suspicious_updates.csv" << 'EOF'
timestamp_utc,prefix,origin_asn,as_path,peer_ip,action_recommended
2026-12-03T14:37:18.551Z,203.0.113.0/24,64999,64999 64550 64500,10.255.0.9,reject
2026-12-03T14:37:19.103Z,203.0.113.0/24,64999,64999 64550 64500,10.255.0.9,reject
2026-12-03T14:37:22.880Z,203.0.113.0/24,64999,64999 64550 64500,10.255.0.11,reject
2026-12-03T14:39:15.900Z,203.0.113.0/25,64999,64999,10.255.0.9,reject
2026-12-03T14:41:03.110Z,203.0.113.0/24,64999,64999 64550 64500,10.255.0.11,reject
2026-12-03T14:52:10.770Z,203.0.113.0/24,64999,64999 64550 64500,10.255.0.9,reject
EOF

echo "[solution] Artifacts written to $OUTPUT_DIR"
ls -la "$OUTPUT_DIR"
