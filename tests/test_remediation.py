import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from vibranium_shield import knowledge
from vibranium_shield.fixers import FIXERS
from vibranium_shield.llm import Edit, LLMError, NebiusProposer, PatchProposal
from vibranium_shield.remediation import heal, make_diff, remediate, validate
from vibranium_shield.rules import RULES
from vibranium_shield.scanner import collect, scan_files, write_back

DOCKER = {"Dockerfile": "FROM python:latest\nUSER 1000\nCMD [\"python\"]\n"}


class FakeProposer:
    def __init__(self, *answers):
        self.answers, self.feedback = list(answers), []

    def propose(self, text, finding, guidance, feedback=""):
        self.feedback.append(feedback)
        return self.answers.pop(0), "fake-model"


def answer(old, new, can_fix=True):
    return PatchProposal(can_fix=can_fix, explanation="x", edits=[Edit(old_text=old, new_text=new)])


def only(files, rule):
    return next(f for f in scan_files(files).findings if f.rule_id == rule)


def test_rule_fixes_all_validate(insecure):
    result = heal(insecure)
    assert {p.finding.rule_id for p in result.patches} == set(FIXERS)
    assert all(p.status == "validated" and p.citations for p in result.patches)
    assert result.after.errors == []
    assert not {f.rule_id for f in result.unresolved} & set(FIXERS)


def test_healing_twice_changes_nothing(insecure):
    healed = {**insecure, **heal(insecure).files}
    assert heal(healed).files == {}


def test_diffs_stay_small_and_keep_comments(insecure):
    result = heal(insecure)
    for path, text in result.files.items():
        diff = make_diff(path, insecure[path], text).splitlines()
        removed = [x for x in diff if x.startswith("-") and not x.startswith("---")]
        assert len(removed) <= 5, path
    assert "# floating tag" in result.files["k8s/deployment.yaml"]
    assert "# public HTTPS is fine" in result.files["terraform/main.tf"]


def test_stored_patches_hide_secrets(insecure):
    assert "example-not-a-real" not in "".join(p.model_dump_json() for p in heal(insecure).patches)


def test_two_adds_are_both_fixed():
    files = {"Dockerfile": "FROM a:1\nADD a /a\nADD b /b\nUSER 1\n"}
    assert heal(files).files["Dockerfile"] == "FROM a:1\nCOPY a /a\nCOPY b /b\nUSER 1\n"


# Validation


@pytest.mark.parametrize(
    ("new", "failed"),
    [
        ("USER 1000\n", "Syntax is valid"),
        (DOCKER["Dockerfile"] + "# same\n", "Finding is resolved"),
        ("FROM python:3.12\nCMD [\"python\"]\n", "No new findings"),
        ("FROM python:3.12\nUSER 1000\n", "Nothing was deleted"),
    ],
)
def test_bad_patches_are_rejected(new, failed):
    checks = validate(DOCKER, only(DOCKER, "DF002"), new)
    assert [c.name for c in checks if not c.passed] == [failed]


def test_deleting_the_resource_is_not_a_fix(insecure):
    path = "terraform/main.tf"
    files = {path: insecure[path]}
    text = insecure[path]
    start = text.index('resource "aws_iam_policy"')
    checks = validate(files, only(files, "TF008"), text[:start])
    assert "Nothing was deleted" in [c.name for c in checks if not c.passed]


# Model loop


def test_model_gets_feedback_and_can_recover():
    llm = FakeProposer(answer("not in file", "x"), answer("python:latest", "python:latest"),
                       answer("python:latest", "python:3.12-slim"))
    patch, text = remediate(DOCKER, only(DOCKER, "DF002"), llm)
    assert (patch.status, patch.source, patch.model) == ("validated", "llm", "fake-model")
    assert "python:3.12-slim" in text
    assert "exactly once" in llm.feedback[1]
    assert "still reported" in llm.feedback[2]


def test_model_gives_up_after_three_rejections():
    llm = FakeProposer(*[answer("nope", "x")] * 3)
    patch, text = remediate(DOCKER, only(DOCKER, "DF002"), llm)
    assert patch.status == "rejected"
    assert text == DOCKER["Dockerfile"]


def test_model_can_decline():
    assert remediate(DOCKER, only(DOCKER, "DF002"), FakeProposer(answer("a", "b", can_fix=False))) is None
    assert heal(DOCKER, FakeProposer(answer("a", "b", can_fix=False))).files == {}


@pytest.fixture
def stub():
    """An OpenAI-compatible server that records requests."""

    class Handler(BaseHTTPRequestHandler):
        requests, status, content = [], 200, "{}"

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            type(self).requests.append(body)
            ok = self.status == 200 and body["model"] != "broken"
            message = {"role": "assistant", "content": self.content}
            reply = {
                "id": "1", "object": "chat.completion", "created": 0, "model": body["model"],
                "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
            }
            data = json.dumps(reply if ok else {"error": {"message": "no"}}).encode()
            self.send_response(200 if ok else (self.status if self.status != 200 else 404))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Handler.url = f"http://127.0.0.1:{server.server_port}/v1/"
    yield Handler
    server.shutdown()


def test_nebius_request_hides_secrets_and_restores_them(stub):
    files = {"Dockerfile": "FROM a:1\nENV API_TOKEN=hunter2hunter2\nUSER 1\n"}
    stub.content = answer("ENV API_TOKEN=__VSHIELD_SECRET_1__\n", "").model_dump_json()
    llm = NebiusProposer("key", stub.url, ["broken", "good"])
    patch, text = remediate(files, only(files, "DF004"), llm)
    assert patch.status == "validated"
    assert patch.model == "good"  # the first model failed, so the second was used
    assert text == "FROM a:1\nUSER 1\n"
    sent = json.dumps(stub.requests)
    assert "hunter2" not in sent
    assert stub.requests[-1]["response_format"]["type"] == "json_schema"


def test_bad_key_is_reported(stub):
    stub.status = 401
    with pytest.raises(LLMError, match="API key"):
        heal(DOCKER, NebiusProposer("bad", stub.url, ["good"]))


# Knowledge


def test_every_rule_maps_to_known_standards():
    entries = knowledge.default().entries
    assert all(s in entries for r in RULES.values() for s in r.standards)


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("runAsNonRoot privileged container", "owasp-k01"),
        ("encrypt database storage", "sonar-tf-s6303"),
        ("pull request secrets pipeline untrusted", "owasp-cicd-4"),
    ],
)
def test_search(query, expected):
    assert expected in [e.id for e in knowledge.default().search(query, 3)]


def test_write_back_keeps_crlf(tmp_path):
    (tmp_path / "Dockerfile").write_bytes(b"FROM a:1\r\nADD a /a\r\nUSER 1\r\n")
    files, _ = collect(tmp_path)
    write_back(tmp_path, heal(files).files)
    assert (tmp_path / "Dockerfile").read_bytes() == b"FROM a:1\r\nCOPY a /a\r\nUSER 1\r\n"
