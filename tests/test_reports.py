import json
import sqlite3

import httpx
import pytest

from vibranium_shield import reports
from vibranium_shield.cli import main
from vibranium_shield.drift import detect
from vibranium_shield.github import GitHub, GitHubError, blob_sha
from vibranium_shield.lineage import Lineage
from vibranium_shield.models import Stride
from vibranium_shield.remediation import heal
from vibranium_shield.scanner import scan_files


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("VSHIELD_DB", str(tmp_path / "db" / "lineage.db"))
    for name in ("NEBIUS_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "VSHIELD_API_TOKEN"):
        monkeypatch.delenv(name, raising=False)


# Lineage


def test_lineage_records_runs_and_verifies(insecure):
    log = Lineage()
    result = heal(insecure)
    run_id, head = log.record_heal("demo", result)
    log.record_scan("demo", result.after)
    state = log.verify()
    assert state["valid"] and state["events"] == len(result.patches) + 3
    run = next(r for r in log.runs() if r["run_id"] == run_id)
    assert (run["found"], run["remaining"], run["patches"]) == (30, 11, 19)
    assert log.events(run_id)[-1]["hash"] == head
    assert b"example-not-a-real" not in log.path.read_bytes()


@pytest.mark.parametrize(
    "sql", ["UPDATE events SET payload = '{}' WHERE seq = 2", "DELETE FROM events WHERE seq = 2"]
)
def test_tampering_is_detected(insecure, sql):
    log = Lineage()
    log.record_heal("demo", heal(insecure))
    db = sqlite3.connect(log.path)
    db.execute(sql)
    db.commit()
    db.close()
    state = log.verify()
    assert not state["valid"] and state["broken_at"] in (2, 3)


# Drift

PLAN = {
    "format_version": "1.2",
    "resource_drift": [
        {"address": "aws_instance.a", "change": {
            "actions": ["update"], "before": {"tags": {"env": "a"}}, "after": {"tags": {"env": "b"}}}},
        {"address": "aws_security_group.b", "change": {
            "actions": ["update"],
            "before": {"ingress": [{"cidr": "10.0.0.0/8"}]}, "after": {"ingress": [{"cidr": "0.0.0.0/0"}]}}},
        {"address": "aws_db_instance.c", "change": {
            "actions": ["update"], "before": {"x": "old-value", "password": "p1"},
            "after": {"x": "new-value", "password": "p2"},
            "before_sensitive": {"x": True}, "after_sensitive": {"x": True}}},
        {"address": "aws_s3_bucket.d", "change": {"actions": ["delete"], "before": {}, "after": None}},
        {"address": "aws_s3_bucket.same", "change": {"actions": ["update"], "before": {"a": 1}, "after": {"a": 1}}},
    ],
}


def test_drift_is_ranked_and_hides_sensitive_values():
    items = {i.address: i for i in detect(PLAN)}
    assert set(items) == {"aws_instance.a", "aws_security_group.b", "aws_db_instance.c", "aws_s3_bucket.d"}
    assert items["aws_security_group.b"].severity == "high"
    assert items["aws_security_group.b"].changes[0].path == "ingress[0].cidr"
    assert items["aws_instance.a"].severity == "low"
    assert items["aws_s3_bucket.d"].action == "deleted"
    dump = items["aws_db_instance.c"].model_dump_json()
    assert not any(v in dump for v in ("old-value", "new-value", "p1", "p2"))


def test_drift_rejects_other_json():
    with pytest.raises(ValueError, match="Terraform plan"):
        detect({})


# Reports


def test_threat_model_covers_every_finding(insecure):
    result = scan_files(insecure)
    text = reports.threat_model(result, "demo")
    assert all(f"## {s.value}" in text for s in Stride)
    assert all(f"{f.file}:{f.line} ({f.rule_id})" in text for f in result.findings)


def test_file_content_cannot_inject_markdown():
    text = "FROM evil|<img>@someone/x\nUSER 1\n"
    out = reports.threat_model(scan_files({"Dockerfile": text}))
    assert "<img>" not in out and "@someone" not in out


def test_sarif_shape(insecure):
    result = scan_files(insecure)
    run = reports.sarif(result)["runs"][0]
    assert len(run["results"]) == len(result.findings)
    for r in run["results"]:
        assert run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == r["ruleId"]


# Pull requests


def fake_github(remote: dict[str, bytes], calls: list):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/repos/o/r")
        calls.append((request.method, path, json.loads(request.content or b"null")))
        if request.method == "GET":
            tree = [{"path": p, "type": "blob", "mode": "100644", "sha": blob_sha(c)} for p, c in remote.items()]
            return httpx.Response(200, json={
                "": {"default_branch": "main"}, "/git/ref/heads/main": {"object": {"sha": "c0"}},
                "/git/commits/c0": {"tree": {"sha": "t0"}}, "/git/trees/t0": {"tree": tree},
            }[path.rstrip("/")])
        return httpx.Response(201, json={"sha": "new", "html_url": "https://github.com/o/r/pull/1"})

    return GitHub("o/r", "token", httpx.MockTransport(handler))


def test_pull_request_goes_to_a_new_branch(insecure):
    result = heal(insecure)
    calls: list = []
    gh = fake_github({p: t.encode() for p, t in insecure.items()}, calls)
    title, body = reports.pull_request(result.patches, result.unresolved, "abc")
    assert gh.open_pull_request(insecure, result.files, title, body, "vibranium-shield/x").endswith("/pull/1")
    posts = {path: body for method, path, body in calls if method == "POST"}
    assert posts["/git/refs"]["ref"] == "refs/heads/vibranium-shield/x"
    assert posts["/pulls"]["base"] == "main"
    assert {e["path"] for e in posts["/git/trees"]["tree"]} == set(result.files)
    assert not any(method in {"PATCH", "PUT", "DELETE"} for method, _, _ in calls)
    assert "example-not-a-real" not in body


def test_pull_request_stops_if_github_has_other_content():
    calls: list = []
    gh = fake_github({"Dockerfile": b"FROM other:1\n"}, calls)
    with pytest.raises(GitHubError, match="differ"):
        gh.open_pull_request({"Dockerfile": "FROM a:1\n"}, {"Dockerfile": "FROM b:1\n"}, "t", "b", "x")
    assert all(method == "GET" for method, _, _ in calls)


# CLI


def test_cli_exit_codes(tmp_path, capsys):
    folder = tmp_path / "p"
    folder.mkdir()
    (folder / "Dockerfile").write_text("FROM a:1\nADD a /a\nUSER 1\n")
    assert main(["scan", str(folder)]) == 0
    assert main(["scan", str(folder), "--fail-on", "low"]) == 1
    (folder / "bad.tf").write_text("resource {{")
    assert main(["scan", str(folder)]) == 1
    assert main(["scan", str(tmp_path / "missing")]) == 2
    assert main(["lineage", "verify"]) == 0


def test_cli_fix_writes_only_when_asked(tmp_path):
    f = tmp_path / "p" / "Dockerfile"
    f.parent.mkdir()
    f.write_text("FROM a:1\nADD a /a\nUSER 1\n")
    assert main(["fix", str(f.parent)]) == 0
    assert "ADD" in f.read_text()
    assert main(["fix", str(f.parent), "--write"]) == 0
    assert "COPY" in f.read_text()


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_cli_drift_reads_powershell_output(tmp_path, encoding):
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps(PLAN), encoding=encoding)
    assert main(["drift", str(plan)]) == 1


def test_serve_refuses_public_address_without_token():
    assert main(["serve", "--host", "0.0.0.0"]) == 2
