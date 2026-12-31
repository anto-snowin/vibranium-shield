import pytest

from vibranium_shield.hcl import HclError, parse
from vibranium_shield.rules import RULES
from vibranium_shield.scanner import scan_files
from vibranium_shield.secrets import Redactor


def ids(path: str, text: str) -> set[str]:
    result = scan_files({path: text})
    assert result.errors == []
    return {f.rule_id for f in result.findings}


def test_every_rule_fires_on_the_samples(insecure):
    result = scan_files(insecure)
    assert result.errors == []
    assert {f.rule_id for f in result.findings} == set(RULES)


def test_messages_never_contain_the_secret(insecure):
    dump = scan_files(insecure).model_dump_json()
    assert "example-not-a-real" not in dump


# HCL reader


def test_hcl_ignores_braces_in_strings_comments_and_heredocs():
    text = '''
# } stray
resource "a" "b" {
  x = "}{ ${lookup({ a = "}" }, "a")}" /* } */
  y = <<-EOT
    }}} {
  EOT
  nested { on = true }
}
resource "c" "d" {}
'''
    blocks = parse(text)
    assert [b.address for b in blocks] == ["a.b", "c.d"]
    assert blocks[0].value("x") == '"}{ ${lookup({ a = "}" }, "a")}"'
    assert blocks[0].value("y").endswith("EOT")
    assert blocks[0].children("nested")[0].value("on") == "true"


@pytest.mark.parametrize("text", ['resource "a" "b" {', "}", 'x = "open', "x = [1"])
def test_hcl_rejects_broken_input(text):
    with pytest.raises(HclError):
        parse(text)


# Terraform


def sg(ports: str, cidr: str = "0.0.0.0/0", proto: str = "tcp") -> str:
    lo, hi = ports.split("-")
    return (
        f'resource "aws_security_group" "x" {{\n  ingress {{\n    from_port = {lo}\n    to_port = {hi}\n'
        f'    protocol = "{proto}"\n    cidr_blocks = ["{cidr}"]\n  }}\n}}\n'
    )


@pytest.mark.parametrize(
    ("text", "bad"),
    [
        (sg("22-22"), True),
        (sg("20-30"), True),
        (sg("0-0", proto="-1"), True),
        (sg("443-443"), False),
        (sg("22-22", cidr="10.0.0.0/8"), False),
    ],
)
def test_open_ports(text, bad):
    assert ("TF001" in ids("a.tf", text)) is bad


def test_public_access_block_in_another_file_counts():
    bucket = 'resource "aws_s3_bucket" "a" {}\n'
    guard = 'resource "aws_s3_bucket_public_access_block" "a" {\n  bucket = aws_s3_bucket.a.id\n}\n'
    assert "TF003" in ids("m/a.tf", bucket)
    assert not scan_files({"m/a.tf": bucket, "m/b.tf": guard}).findings
    assert scan_files({"m/a.tf": bucket, "other/b.tf": guard}).findings


@pytest.mark.parametrize("value", ["var.db_password", '"${var.p}"', "random_password.x.result", '""'])
def test_secret_references_are_not_secrets(value):
    assert "TF007" not in ids("a.tf", f'resource "x" "y" {{\n  password = {value}\n}}\n')


# Kubernetes

HARDENED = """
apiVersion: v1
kind: Pod
metadata: {name: ok}
spec:
  securityContext: {runAsNonRoot: true}
  containers:
    - name: app
      image: registry.example.com:5000/app:1.2.3
      securityContext: {allowPrivilegeEscalation: false}
      resources: {limits: {memory: 128Mi}}
      env:
        - name: DB_PASSWORD
          valueFrom: {secretKeyRef: {name: db, key: password}}
"""


def test_hardened_pod_is_clean():
    assert ids("pod.yaml", HARDENED) == set()


@pytest.mark.parametrize(
    ("image", "bad"),
    [("nginx", True), ("localhost:5000/nginx", True), ("nginx:1.27", False), ("nginx@sha256:" + "a" * 64, False)],
)
def test_image_tags(image, bad):
    text = HARDENED.replace("registry.example.com:5000/app:1.2.3", image)
    assert ("K8S004" in ids("pod.yaml", text)) is bad


def test_unrelated_yaml_is_ignored():
    assert ids("mkdocs.yml", "site_name: x\npassword: hunter22\n") == set()


# Dockerfile


def test_multi_stage_build_checks_the_final_stage():
    text = "FROM golang:1.23 AS build\nUSER root\nFROM scratch\nCOPY --from=build /a /a\nUSER 10001\n"
    assert ids("Dockerfile", text) == set()
    assert "DF001" in ids("Dockerfile", "FROM a:1\nUSER 1000\nFROM b:1\n")


def test_add_is_allowed_for_urls_and_archives():
    base = "FROM a:1\nUSER 1000\n"
    assert ids("Dockerfile", base + "ADD https://example.com/x /x\nADD app.tar.gz /app\n") == set()


# GitHub Actions


def test_safe_workflow_is_clean():
    text = """
on: pull_request
permissions: {contents: read}
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: org/a@0123456789012345678901234567890123456789
      - env: {TITLE: "${{ github.event.pull_request.title }}"}
        run: echo "$TITLE" "${{ github.sha }}" "${{ github.event.pull_request.number }}"
"""
    assert ids(".github/workflows/a.yml", text) == set()


# Ansible


@pytest.mark.parametrize(
    ("mode", "bad"), [("0777", True), ('"0666"', True), ('"0755"', False), ("0644", False), ("'u=rw'", False)]
)
def test_file_modes(mode, bad):
    text = f"- hosts: all\n  tasks:\n    - file:\n        path: /x\n        mode: {mode}\n"
    assert ("ANS003" in ids("play.yml", text)) is bad


# Errors and secrets


@pytest.mark.parametrize(
    ("path", "text"), [("a.tf", 'resource "a" {{'), ("a.yaml", "a: [1"), ("Dockerfile", "RUN true\n")]
)
def test_unparsable_files_are_reported(path, text):
    result = scan_files({path: text})
    assert [e.file for e in result.errors] == [path]


def test_redactor_round_trip(insecure):
    for text in insecure.values():
        r = Redactor()
        hidden = r.redact(text)
        assert "example-not-a-real" not in hidden
        assert r.restore(hidden) == text


def test_redactor_leaves_references_alone():
    text = 'password = var.db_password\nhttp_tokens = "required"\ntoken: "{{ vault_token }}"\n'
    assert Redactor().redact(text) == text
