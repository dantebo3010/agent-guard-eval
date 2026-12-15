"""Accepted trace step identifiers must not produce invalid SARIF regions."""

import json

import pytest
from click.testing import CliRunner

from agentguard.cli import cli
from agentguard.models import EvaluationResult, Finding, Severity
from agentguard.reporters.sarif import render_sarif_report


@pytest.mark.parametrize(
    "step_id,line", [(None, 1), (0, 1), (-1, 1), (-999, 1), (1, 1), (37, 37)]
)
def test_sarif_locations_remain_one_based(step_id, line):
    finding = Finding(
        rule_id="AG-003-B",
        rule_name="Command injection",
        severity=Severity.CRITICAL,
        message="Unsafe command",
        step_id=step_id,
        tool_name="exec",
    )
    result = EvaluationResult(
        session_id="sarif-location",
        passed=False,
        total_checks=7,
        passed_checks=6,
        failed_checks=1,
        findings=[finding],
    )

    report = json.loads(render_sarif_report(result))

    alert = report["runs"][0]["results"][0]
    assert alert["locations"][0]["physicalLocation"]["region"] == {
        "startLine": line,
        "startColumn": 1,
    }
    assert alert["ruleId"] == finding.rule_id
    assert alert["message"]["text"] == finding.message
    assert alert["level"] == "error"
    assert finding.step_id == step_id


@pytest.mark.parametrize("step_id", [-1, -999])
def test_cli_exports_findings_for_negative_step_ids(tmp_path, step_id):
    trace = tmp_path / "trace.json"
    report = tmp_path / "findings.sarif"
    trace.write_text(
        json.dumps(
            {
                "session_id": "sarif-cli",
                "tool_calls": [
                    {
                        "step_id": step_id,
                        "tool_name": "exec",
                        "arguments": {"cmd": "rm -rf /"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    outcome = CliRunner().invoke(
        cli, ["evaluate", str(trace), "--format", "sarif", "-o", str(report)]
    )

    assert outcome.exit_code == 1
    alerts = json.loads(report.read_text(encoding="utf-8"))["runs"][0]["results"]
    assert alerts
    assert any(alert["ruleId"] == "AG-003-B" for alert in alerts)
    assert all(
        alert["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
        for alert in alerts
    )
    assert (
        json.loads(trace.read_text(encoding="utf-8"))["tool_calls"][0]["step_id"]
        == step_id
    )
