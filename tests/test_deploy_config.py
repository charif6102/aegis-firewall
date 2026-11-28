"""Static checks on deployment files (Helm and Docker are linted for real in CI)."""

from pathlib import Path

import yaml

from aegis.policy.engine import PolicyEngine
from aegis.redteam.env import Workspace

ROOT = Path(__file__).resolve().parents[1]


def test_helm_values_policy_is_valid():
    values = yaml.safe_load((ROOT / "deploy/helm/aegis/values.yaml").read_text())
    for name, body in values["policies"].items():
        eng = PolicyEngine.from_yaml(body)
        assert eng.doc.rules, name
        issues = [i for i in eng.lint(Workspace.seed().registry().all()) if "must come from context" not in i]
        assert issues == []


def test_yaml_files_parse():
    for f in [
        "docker-compose.yml",
        "deploy/docker/otel-collector.yaml",
        "deploy/docker/prometheus.yml",
        ".github/workflows/ci.yml",
        "deploy/helm/aegis/Chart.yaml",
        "deploy/helm/aegis/values.yaml",
        "examples/mcp_upstreams.yaml",
    ]:
        assert yaml.safe_load((ROOT / f).read_text()), f


def test_dockerfile_hardening():
    df = (ROOT / "Dockerfile").read_text()
    assert "USER 10001" in df and "HEALTHCHECK" in df and "AS build" in df


def test_shipped_policies_load():
    for f in (ROOT / "policies").glob("*.yaml"):
        PolicyEngine.from_path(f)


def test_example_policies_in_values_are_valid():
    for f in ("examples/values-incident-freeze.yaml",):
        for body in yaml.safe_load((ROOT / f).read_text())["policies"].values():
            assert PolicyEngine.from_yaml(body).doc.rules


def test_single_file_policy_dir_keeps_its_name(tmp_path):
    (tmp_path / "default.yaml").write_text("version: 1\nname: incident-freeze\nrules: []\n")
    assert PolicyEngine.from_path(tmp_path).doc.name == "incident-freeze"
