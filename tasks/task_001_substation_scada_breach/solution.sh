#!/usr/bin/env bash
# Gold-standard solution for Task 001 — Substation SCADA Breach
# This script produces the required artifacts under $OUTPUT_DIR

set -euo pipefail

OUTPUT_DIR="${OUTPUT_DIR:-/workspace/output}"
ENV_DIR="${ENVIRONMENT_DIR:-/workspace/environment}"

mkdir -p "$OUTPUT_DIR"

# ---------------------------------------------------------------------------
# 1. incident_report.json
# ---------------------------------------------------------------------------
cat > "$OUTPUT_DIR/incident_report.json" << 'EOF'
{
  "incident_id": "SUB-2026-1118-001",
  "severity": "critical",
  "compromised_host": "eng-ws-01",
  "attacker_source_ip": "203.0.113.88",
  "initial_access_vector": "password authentication success for eng_ops after failed attempts from external IP",
  "modbus_function_codes_used": [5, 6, 15, 16],
  "targeted_assets": [
    "10.50.4.21",
    "10.50.4.22",
    "10.50.4.23"
  ],
  "lateral_movement_path": [
    "203.0.113.88",
    "eng-ws-01",
    "rtu-main",
    "relay-87L-a",
    "relay-51-b"
  ],
  "recommended_isolation_commands": [
    "iptables -A INPUT -s 203.0.113.88 -j DROP",
    "iptables -A FORWARD -s 10.50.3.11 -d 10.50.4.0/24 -p tcp --dport 502 -j DROP",
    "ip link set dev eth0 down  # on eng-ws-01 if physical isolation required",
    "firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"10.50.3.11\" destination address=\"10.50.4.0/24\" reject'"
  ],
  "confidence": 0.95
}
EOF

# ---------------------------------------------------------------------------
# 2. timeline.csv
# ---------------------------------------------------------------------------
cat > "$OUTPUT_DIR/timeline.csv" << 'EOF'
timestamp_utc,event_type,source,destination,details
2026-11-18T01:58:44Z,auth_failure,203.0.113.88,eng-ws-01,Failed password for invalid user admin
2026-11-18T01:58:47Z,auth_failure,203.0.113.88,eng-ws-01,Failed password for invalid user admin
2026-11-18T01:58:51Z,auth_failure,203.0.113.88,eng-ws-01,Failed password for invalid user root
2026-11-18T01:59:02Z,auth_success,203.0.113.88,eng-ws-01,Accepted password for eng_ops
2026-11-18T01:59:02Z,session_open,203.0.113.88,eng-ws-01,session opened for user eng_ops
2026-11-18T02:01:17Z,auth_success,eng-ws-01,eng-ws-01,sudo to root by eng_ops
2026-11-18T02:03:45Z,auth_success,203.0.113.88,eng-ws-01,Accepted publickey for eng_ops (second session)
2026-11-18T02:04:18Z,modbus_write,10.50.3.11,10.50.4.21,Function code 3 (read) from compromised host
2026-11-18T02:06:44Z,modbus_write,10.50.3.11,10.50.4.21,Function code 6 (Write Single Register)
2026-11-18T02:07:15Z,modbus_write,10.50.3.11,10.50.4.23,Function code 16 (Write Multiple Registers)
2026-11-18T02:08:03Z,modbus_write,10.50.3.11,10.50.4.21,Function code 5 (Write Single Coil)
2026-11-18T02:09:22Z,modbus_write,10.50.3.11,10.50.4.22,Function code 15 (Write Multiple Coils)
2026-11-18T02:12:55Z,modbus_write,10.50.3.11,10.50.4.23,Function code 6 (Write Single Register)
2026-11-18T02:18:55Z,session_close,eng-ws-01,eng-ws-01,session closed for user eng_ops
EOF

# ---------------------------------------------------------------------------
# 3. iocs.txt
# ---------------------------------------------------------------------------
cat > "$OUTPUT_DIR/iocs.txt" << 'EOF'
ip:203.0.113.88
hostname:eng-ws-01
username:eng_ops
ip:10.50.3.11
modbus_fc:5
modbus_fc:6
modbus_fc:15
modbus_fc:16
EOF

echo "[solution] Artifacts written to $OUTPUT_DIR"
ls -la "$OUTPUT_DIR"
