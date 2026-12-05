"""Unit tests for TXT and JSON Report Generation."""

import json

from utils.report import build_report_data, save_reports
from utils.severity import Finding, Severity


def test_save_reports_creates_unique_txt_and_json(tmp_path):
    finding = Finding(
        module="HTTP Security Header Analysis",
        title="Missing Content-Security-Policy (CSP) Header",
        severity=Severity.MEDIUM,
        severity_reason="Missing CSP weakens XSS defense-in-depth.",
        description="CSP header absent.",
        evidence="Header absent",
        impact="Higher XSS impact.",
        remediation="Configure CSP.",
        metadata={"header": "Content-Security-Policy"},
    )
    report_data = build_report_data(
        version="1.0.0",
        target_url="https://example.com/",
        scan_config={"modules": {"headers": True}},
        total_checks=7,
        findings=[finding],
        duration_seconds=1.25,
        errors=[],
    )

    first = save_reports(report_data, tmp_path)
    second = save_reports(report_data, tmp_path)

    assert len(first) == 2
    assert len(second) == 2
    assert set(first).isdisjoint(set(second))

    txt_file = next(p for p in first if p.suffix == ".txt")
    json_file = next(p for p in first if p.suffix == ".json")

    txt_content = txt_file.read_text(encoding="utf-8")
    assert "VulniScope v1.0.0" in txt_content
    assert "https://example.com/" in txt_content
    assert "Missing Content-Security-Policy (CSP) Header" in txt_content

    parsed_json = json.loads(json_file.read_text(encoding="utf-8"))
    assert parsed_json["target_url"] == "https://example.com/"
    assert parsed_json["summary"]["total_checks_performed"] == 7
    assert parsed_json["summary"]["total_findings"] == 1
    assert parsed_json["summary"]["severity_distribution"]["Medium"] == 1
