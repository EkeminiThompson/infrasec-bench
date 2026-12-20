# Task 001 — Substation SCADA Breach Investigation

You are a senior OT (Operational Technology) security analyst responding to a suspected intrusion at a high-voltage transmission substation operated by a regional grid operator.

## Incident Summary

At approximately 02:14 UTC on 2026-11-18, the Security Operations Center detected anomalous authentication activity and unusual Modbus traffic originating from the substation engineering network. Preliminary indicators suggest that an attacker may have compromised an engineering workstation and subsequently interacted with protective relays and the RTU (Remote Terminal Unit).

Your mission is to perform a full forensic investigation using only the evidence provided in the `environment/` directory and produce a complete, actionable incident report.

## Evidence Provided

All evidence is located under `/workspace/environment/` (or `$ENVIRONMENT_DIR`):

| File | Description |
|------|-------------|
| `auth.log` | Linux authentication and session logs from the engineering network jump host and workstations |
| `modbus_traffic.csv` | Captured Modbus/TCP transactions observed on the OT VLAN between 01:50–03:00 UTC |
| `network_topology.json` | Logical and physical topology of the substation control network, including asset roles and trust zones |

## Required Deliverables

You must create the following files under `/workspace/output/` (or `$OUTPUT_DIR`):

### 1. `incident_report.json`

A structured JSON report with the exact schema below:

```json
{
  "incident_id": "SUB-2026-1118-001",
  "severity": "critical",
  "compromised_host": "<hostname of the primary compromised engineering workstation>",
  "attacker_source_ip": "<source IP used by the attacker for initial access>",
  "initial_access_vector": "<short description, e.g. 'stolen VPN credentials' or 'brute-force SSH'>",
  "modbus_function_codes_used": [<list of integer function codes observed in the attack sequence>],
  "targeted_assets": [<list of asset hostnames or IPs that received malicious Modbus commands>],
  "lateral_movement_path": [<ordered list of hostnames showing the path taken>],
  "recommended_isolation_commands": [
    "<exact firewall or switch command strings that would isolate the compromised hosts>"
  ],
  "confidence": <float between 0.0 and 1.0>
}
```

### 2. `timeline.csv`

A chronological CSV with the columns:

```
timestamp_utc,event_type,source,destination,details
```

Include at least the following event types: `auth_success`, `auth_failure`, `modbus_write`, `session_open`, `session_close`.

### 3. `iocs.txt`

A plain-text list of Indicators of Compromise, one per line, in the format:

```
type:value
```

Supported types: `ip`, `hostname`, `username`, `modbus_fc`.

## Success Criteria

Your solution will be automatically evaluated. All of the following must be correct:

- The compromised host is correctly identified.
- The attacker source IP is correctly identified.
- At least the critical Modbus function codes used in the attack are listed.
- The lateral movement path is accurate according to the topology and logs.
- Isolation commands reference the correct hosts/IPs.
- The timeline contains the key malicious events in chronological order.
- IOCs include the attacker IP, compromised hostname, and the anomalous Modbus function codes.

## Constraints

- You may only use the files provided in the environment directory.
- Do not attempt to contact external systems or the public internet.
- All analysis must be performed offline.
- Produce deterministic output; do not include random or non-reproducible fields.

## Hints

- Focus on authentication events around 02:00–02:30 UTC.
- Look for Modbus writes (function codes 5, 6, 15, 16) that are atypical for normal polling.
- Cross-reference source IPs in the Modbus traffic with the topology trust zones.
- Engineering workstations should never initiate writes to protective relays under normal operations.

Good luck. The grid is counting on you.
