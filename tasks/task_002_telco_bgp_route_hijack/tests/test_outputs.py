"""
Pytest suite for Task 002 — Telco BGP Route Hijack
"""

from __future__ import annotations

import csv
import json
import os
from pathlib import Path

import pytest

OUTPUT_DIR = Path(os.environ.get("OUTPUT_DIR", "/workspace/output"))


@pytest.fixture(scope="module")
def hijack_report():
    path = OUTPUT_DIR / "hijack_report.json"
    assert path.exists(), f"Missing required artifact: {path}"
    with path.open() as f:
        return json.load(f)


@pytest.fixture(scope="module")
def mitigation_plan():
    path = OUTPUT_DIR / "mitigation_plan.md"
    assert path.exists(), f"Missing required artifact: {path}"
    return path.read_text()


@pytest.fixture(scope="module")
def suspicious_rows():
    path = OUTPUT_DIR / "suspicious_updates.csv"
    assert path.exists(), f"Missing required artifact: {path}"
    with path.open(newline="") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    assert len(rows) > 0, "suspicious_updates.csv is empty"
    return rows


# ---------------------------------------------------------------------------
# hijack_report.json
# ---------------------------------------------------------------------------

def test_incident_id(hijack_report):
    assert hijack_report.get("incident_id") == "BGP-2026-1203-014"


def test_severity(hijack_report):
    assert hijack_report.get("severity") in ("high", "critical")


def test_affected_prefix(hijack_report):
    prefix = hijack_report.get("affected_prefix", "")
    assert prefix == "203.0.113.0/24"


def test_legitimate_origin(hijack_report):
    assert int(hijack_report.get("legitimate_origin_asn")) == 64500


def test_malicious_origin(hijack_report):
    assert int(hijack_report.get("malicious_origin_asn")) == 64999


def test_malicious_as_path(hijack_report):
    path = [int(x) for x in hijack_report.get("malicious_as_path", [])]
    assert path[0] == 64999
    assert 64500 in path


def test_hijack_type(hijack_report):
    htype = hijack_report.get("hijack_type", "").lower()
    assert htype in ("path_manipulation", "origin_hijack", "more_specific", "other")


def test_first_seen(hijack_report):
    ts = hijack_report.get("first_seen_utc", "")
    assert ts.startswith("2026-12-03T14:37")


def test_confidence(hijack_report):
    conf = float(hijack_report.get("confidence", 0))
    assert 0.5 <= conf <= 1.0


# ---------------------------------------------------------------------------
# mitigation_plan.md
# ---------------------------------------------------------------------------

def test_mitigation_has_immediate_actions(mitigation_plan):
    assert "Immediate Actions" in mitigation_plan or "immediate" in mitigation_plan.lower()


def test_mitigation_mentions_filter(mitigation_plan):
    text = mitigation_plan.lower()
    assert "filter" in text or "route-map" in text or "prefix-list" in text


def test_mitigation_mentions_rpki_or_roa(mitigation_plan):
    text = mitigation_plan.lower()
    assert "rpki" in text or "roa" in text


def test_mitigation_references_malicious_asn_or_prefix(mitigation_plan):
    assert "64999" in mitigation_plan or "203.0.113.0" in mitigation_plan


# ---------------------------------------------------------------------------
# suspicious_updates.csv
# ---------------------------------------------------------------------------

def test_suspicious_has_required_columns(suspicious_rows):
    required = {"timestamp_utc", "prefix", "origin_asn", "as_path", "peer_ip", "action_recommended"}
    assert required.issubset(set(suspicious_rows[0].keys()))


def test_suspicious_contains_main_prefix(suspicious_rows):
    prefixes = {r["prefix"] for r in suspicious_rows}
    assert "203.0.113.0/24" in prefixes


def test_suspicious_origin_is_malicious(suspicious_rows):
    origins = {int(r["origin_asn"]) for r in suspicious_rows}
    assert 64999 in origins


def test_suspicious_action_reject(suspicious_rows):
    actions = {r["action_recommended"].lower() for r in suspicious_rows}
    assert "reject" in actions or any("block" in a or "drop" in a for a in actions)
