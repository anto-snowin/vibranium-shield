import pytest
from fastapi.testclient import TestClient

from vibranium_shield.api import app
from vibranium_shield.scanner import scan_files

BAD = {"files": {"Dockerfile": "FROM python:latest\nADD . /app\n"}}


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("VSHIELD_DB", str(tmp_path / "lineage.db"))
    for name in ("NEBIUS_API_KEY", "VSHIELD_API_TOKEN"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def client():
    return TestClient(app, base_url="http://localhost", client=("127.0.0.1", 1))


def test_heal_and_audit(client):
    data = client.post("/api/heal", json=BAD).json()
    assert data["result"]["files"]["Dockerfile"].endswith("USER 10001\n")
    assert data["result"]["after"]["counts_by_severity"]["high"] == 0
    assert client.get("/api/runs").json()[0]["run_id"] == data["run_id"]
    assert client.get(f"/api/runs/{data['run_id']}").json()[-1]["kind"] == "result"
    assert client.get("/api/lineage/verify").json()["valid"]
    assert client.get("/api/runs/none").status_code == 404


def test_scan_and_threat_model(client):
    assert len(client.post("/api/scan", json=BAD).json()["findings"]) == 3
    assert "## Tampering" in client.post("/api/threat-model", json=BAD).text


def test_access_rules(client, monkeypatch):
    remote = TestClient(app, base_url="http://localhost", client=("203.0.113.5", 1))
    rebinding = TestClient(app, base_url="http://evil.example", client=("127.0.0.1", 1))
    assert remote.get("/api/runs").status_code == 403
    assert rebinding.get("/api/runs").status_code == 403
    monkeypatch.setenv("VSHIELD_API_TOKEN", "t0ken")
    assert client.get("/api/runs").status_code == 401
    assert remote.get("/api/runs", headers={"Authorization": "Bearer t0ken"}).status_code == 200
    assert remote.get("/api/health").status_code == 200


def test_bad_input(client):
    assert client.post("/api/scan", json={"files": {"a.txt": "x"}}).status_code == 422
    assert client.post("/api/scan", json={"files": {"a.tf": "x" * 200_001}}).status_code == 422
    assert client.post("/api/scan", content=b"x", headers={"Content-Length": "9000000"}).status_code == 413
    assert client.post("/api/drift", json={}).status_code == 422
    assert client.post("/api/heal", json={**BAD, "use_llm": True}).status_code == 400


def test_dashboard_has_no_inline_code(client):
    page = client.get("/")
    assert "script-src 'self'" in page.headers["content-security-policy"]
    assert "<script>" not in page.text and "style=" not in page.text
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/index.html").status_code == 404


@pytest.mark.parametrize(
    "files",
    [
        {"Dockerfile": "FROM a:1\nRUN " + "curl " * 30_000},
        {"a.tf": 'x = "' + "a." * 90_000 + '"\n'},
        {"tasks/a.yml": "- &a0 {debug: {}}\n" + "".join(
            f"- &a{i} {{block: [*a{i - 1}, *a{i - 1}]}}\n" for i in range(1, 40))},
    ],
)
def test_hostile_files_finish_quickly(files):
    assert scan_files(files).duration_ms < 5000
