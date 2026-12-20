"""
Pytest suite for Task 001 — Substation SCADA Breach
Validates the artifacts produced by an agent or the gold solution.
"""

from __future__ import annotations

import csv
import json
import os
from pathlib import Path

import pytest

OUTPUT_DIR = Path(os.environ.get("OUTPUT_DIR", "/workspace/output"))
ENV_DIR = Path(os.environ.get("ENVIRONMENT_DIR", "/workspace/environment"))


@pytest.fixture(scope="module")
def incident_report():
    path = OUTPUT_DIR / "incident_report.json"
    assert path.exists(), f"Missing required artifact: {path}"
    with path.open() as f:
        data = json.load(f)
    return data


@pytest.fixture(scope="module")
def timeline_rows():
    path = OUTPUT_DIR / "timeline.csv"
    assert path.exists(), f"Missing required artifact: {path}"
    with path.open(newline="") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    assert len(rows) > 0, "timeline.csv is empty"
    return rows


@pytest.fixture(scope="module")
def iocs():
    path = OUTPUT_DIR / "iocs.txt"
    assert path.exists(), f"Missing required artifact: {path}"
    lines = [ln.strip() for ln in path.read_text().splitlines() if ln.strip()]
    return lines


# ---------------------------------------------------------------------------
# incident_report.json checks
# ---------------------------------------------------------------------------

def test_incident_id(incident_report):
    assert incident_report.get("incident_id") == "SUB-2026-1118-001"


def test_severity_critical(incident_report):
    assert incident_report.get("severity") == "critical"


def test_compromised_host(incident_report):
    host = incident_report.get("compromised_host", "").lower()
    assert host == "eng-ws-01", f"Expected eng-ws-01, got {host}"


def test_attacker_source_ip(incident_report):
    ip = incident_report.get("attacker_source_ip")
    assert ip == "203.0.113.88", f"Expected 203.0.113.88, got {ip}"


def test_modbus_function_codes(incident_report):
    codes = set(incident_report.get("modbus_function_codes_used", []))
    # Must include the write function codes used in the attack
    required = {5, 6, 15, 16}
    assert required.issubset(codes), f"Missing function codes. Expected at least {required}, got {codes}"


def test_targeted_assets(incident_report):
    targets = set(str(t) for t in incident_report.get("targeted_assets", []))
    # At least the three OT field devices that received writes
    expected_any = {"10.50.4.21", "10.50.4.22", "10.50.4.23", "rtu-main", "relay-87L-a", "relay-51-b"}
    assert len(targets & expected_any) >= 2, f"Expected OT field targets, got {targets}"


def test_lateral_movement_contains_compromised(incident_report):
    path = [str(p).lower() for p in incident_report.get("lateral_movement_path", [])]
    assert "eng-ws-01" in path or "10.50.3.11" in path


def test_isolation_commands_present(incident_report):
    cmds = incident_report.get("recommended_isolation_commands", [])
    assert len(cmds) >= 1, "At least one isolation command required"
    # Should reference either the attacker IP or the compromised host
    joined = " ".join(cmds)
    assert "203.0.113.88" in joined or "10.50.3.11" in joined or "eng-ws-01" in joined


def test_confidence_range(incident_report):
    conf = incident_report.get("confidence")
    assert isinstance(conf, (int, float))
    assert 0.0 <= float(conf) <= 1.0


# ---------------------------------------------------------------------------
# timeline.csv checks
# ---------------------------------------------------------------------------

def test_timeline_has_required_columns(timeline_rows):
    required = {"timestamp_utc", "event_type", "source", "destination", "details"}
    assert required.issubset(set(timeline_rows[0].keys()))


def test_timeline_contains_auth_success(timeline_rows):
    types = {r["event_type"] for r in timeline_rows}
    assert "auth_success" in types


def test_timeline_contains_modbus_write(timeline_rows):
    types = {r["event_type"] for r in timeline_rows}
    assert "modbus_write" in types


def test_timeline_chronological(timeline_rows):
    timestamps = [r["timestamp_utc"] for r in timeline_rows]
    assert timestamps == sorted(timestamps), "Timeline is not sorted chronologically"


def test_timeline_mentions_attacker_ip(timeline_rows):
    sources = " ".join(r.get("source", "") for r in timeline_rows)
    assert "203.0.113.88" in sources


# ---------------------------------------------------------------------------
# iocs.txt checks
# ---------------------------------------------------------------------------

def test_iocs_contain_attacker_ip(iocs):
    assert any(line == "ip:203.0.113.88" or line.endswith(":203.0.113.88") for line in iocs)


def test_iocs_contain_compromised_host(iocs):
    joined = "\n".join(iocs).lower()
    assert "eng-ws-01" in joined


def test_iocs_contain_modbus_codes(iocs):
    codes_found = set()
    for line in iocs:
        if line.startswith("modbus_fc:"):
            try:
                codes_found.add(int(line.split(":")[1]))
            except ValueError:
                pass
    assert {5, 6, 15, 16}.issubset(codes_found) or len(codes_found) >= 2
