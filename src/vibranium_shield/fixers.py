"""Automatic fixes that need no model.

Each fixer takes the file text and a finding and returns (new text, note), or None if it cannot
make the edit safely. The note tells the reviewer about side effects. Results are still checked by
remediation.validate.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from io import StringIO
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap
from ruamel.yaml.scalarstring import DoubleQuotedScalarString

from .hcl import Block, parse
from .models import Finding
from .scanners import terraform as tf
from .scanners import yaml_files as yf
from .scanners.dockerfile import instructions, plain_add

Fix = tuple[str, str] | None
FIXERS: dict[str, Callable[[str, Finding], Fix]] = {}


def fixes(*rule_ids: str):
    def register(fn):
        for rule_id in rule_ids:
            FIXERS[rule_id] = fn
        return fn

    return register


# Terraform


def _find(text: str, address: str) -> Block | None:
    return next((b for b in parse(text) if b.address == address), None)


def _indent(text: str, offset: int) -> str:
    start = text.rfind("\n", 0, offset) + 1
    return re.match(r"[ \t]*", text[start:]).group()


def _set(text: str, block: Block, name: str, value: str) -> str:
    """Set an attribute, replacing its value or adding a line at the end of the block."""
    if attr := block.attrs.get(name):
        return text[: attr.value_start] + value + text[attr.value_end :]
    pad = _indent(text, block.start)
    body = text[block.body_start : block.end].rstrip()
    # Line the "=" up with the attribute above, as terraform fmt does.
    above = re.match(r"[ \t]*([\w-]+[ \t]*)= ", body.rsplit("\n", 1)[-1])
    label = name.ljust(len(above.group(1)) - 1) if above else name
    return f"{text[: block.body_start]}{body}\n{pad}  {label} = {value}\n{pad}{text[block.end :]}"


_BOOLEANS = {
    "TF004": ("storage_encrypted", "true",
              "Changing this on an existing database makes Terraform replace it. Restore from an encrypted "
              "snapshot copy to keep the data."),
    "TF005": ("publicly_accessible", "false", "Clients outside the VPC will lose access to the database."),
    "TF006": ("encrypted", "true",
              "Changing this on an existing volume makes Terraform replace it. Take a snapshot first."),
}


@fixes(*_BOOLEANS)
def _boolean(text: str, f: Finding) -> Fix:
    block = _find(text, f.resource)
    name, value, note = _BOOLEANS[f.rule_id]
    return (_set(text, block, name, value), note) if block else None


@fixes("TF001")
def _close_port(text: str, f: Finding) -> Fix:
    address, _, rest = f.resource.partition("#")
    index, _, cidr = rest.partition(".")
    res = _find(text, address)
    if not res:
        return None
    block = list(tf.ingress_blocks(res))[int(index)][0]
    attr = block.attrs[cidr]
    private = '"fd00::/8"' if "v6" in cidr else '"10.0.0.0/8"'
    raw = tf.ANYWHERE.sub(private, attr.raw)
    return (text[: attr.value_start] + raw + text[attr.value_end :],
            f"{private} is a placeholder for your private network. Replace it with your VPN or bastion range.")


@fixes("TF002")
def _private_acl(text: str, f: Finding) -> Fix:
    block = _find(text, f.resource)
    return (_set(text, block, "acl", '"private"'), "Anonymous readers will lose access.") if block else None


@fixes("TF003")
def _block_public_access(text: str, f: Finding) -> Fix:
    name = f.resource.split(".", 1)[1]
    return (
        f'{text.rstrip()}\n\nresource "aws_s3_bucket_public_access_block" "{name}" {{\n'
        f"  bucket                  = aws_s3_bucket.{name}.id\n"
        "  block_public_acls       = true\n  block_public_policy     = true\n"
        "  ignore_public_acls      = true\n  restrict_public_buckets = true\n}\n",
        "Public ACLs and bucket policies will stop working for this bucket.",
    )


@fixes("TF007")
def _to_variable(text: str, f: Finding) -> Fix:
    address, _, attr_name = f.resource.rpartition(".")
    block = _find(text, address)
    if not block or block.type != "resource" or attr_name not in block.attrs:
        return None
    var = re.sub(r"\W", "_", f"{block.labels[1]}_{attr_name}")
    if any(b.type == "variable" and b.labels == [var] for b in parse(text)):
        return None
    out = _set(text, block, attr_name, f"var.{var}")
    out = f'{out.rstrip()}\n\nvariable "{var}" {{\n  type      = string\n  sensitive = true\n}}\n'
    return out, f"Rotate the old value: it is still in git history. Supply the new one as TF_VAR_{var}."


@fixes("TF009")
def _imdsv2(text: str, f: Finding) -> Fix:
    block = _find(text, f.resource)
    if not block:
        return None
    note = "Software on the instance that uses IMDSv1 must be updated."
    if options := block.children("metadata_options"):
        return _set(text, options[0], "http_tokens", '"required"'), note
    pad = _indent(text, block.start)
    body = text[block.body_start : block.end].rstrip()
    added = f'\n\n{pad}  metadata_options {{\n{pad}    http_tokens = "required"\n{pad}  }}\n{pad}'
    return text[: block.body_start] + body + added + text[block.end :], note


# YAML


def _edit_yaml(text: str, change: Callable[[list[Any]], bool]) -> str | None:
    """Apply change to the parsed documents and write them back with the original layout."""
    yaml = YAML()
    yaml.preserve_quotes = True
    yaml.width = 10_000
    # Match the file's own list style, or the diff would touch every list.
    indented = re.search(r"^( *)[^\s#-][^\n]*:[ \t]*(?:#[^\n]*)?\n\1( +)- ", text, re.M)
    offset = len(indented.group(2)) if indented else 0
    yaml.indent(mapping=2, sequence=offset + 2, offset=offset)
    yaml.explicit_start = text.lstrip().startswith("---")
    docs = list(yaml.load_all(StringIO(text)))
    if not change([d for d in docs if d is not None]):
        return None
    out = StringIO()
    yaml.dump_all(docs, out)
    result = out.getvalue()
    if offset and re.search(r"^- ", text, re.M) and isinstance(docs[0], list):
        # ruamel also indents a list at the top level; undo that.
        result = re.sub(rf"^ {{{offset}}}", "", result, flags=re.M)
    return result


def _container(docs: list[Any], resource: str) -> dict | None:
    owner, _, name = resource.rpartition("/")
    for doc in docs:
        for obj in yf.objects(doc) if isinstance(doc, dict) else []:
            if yf.object_name(obj) == owner and (spec := yf.pod_spec(obj)):
                return next((c for c in yf.containers(spec) if c.get("name") == name), None)
    return None


_CONTEXT = {
    "K8S001": ("privileged", False, "A workload that manages the node will stop working."),
    "K8S002": ("allowPrivilegeEscalation", False, "Programs that use setuid, such as sudo, will fail."),
    "K8S003": ("runAsNonRoot", True, "The pod will not start if its image runs as root. Set USER in the image first."),
}


@fixes(*_CONTEXT)
def _security_context(text: str, f: Finding) -> Fix:
    key, value, note = _CONTEXT[f.rule_id]

    def change(docs: list[Any]) -> bool:
        c = _container(docs, f.resource)
        if c is None:
            return False
        if not c.get("securityContext"):
            c["securityContext"] = CommentedMap()
        c["securityContext"][key] = value
        return True

    out = _edit_yaml(text, change)
    return (out, note) if out else None


@fixes("K8S005")
def _memory_limit(text: str, f: Finding) -> Fix:
    def change(docs: list[Any]) -> bool:
        c = _container(docs, f.resource)
        if c is None:
            return False
        if not c.get("resources"):
            c["resources"] = CommentedMap()
        if not c["resources"].get("limits"):
            c["resources"]["limits"] = CommentedMap()
        c["resources"]["limits"]["memory"] = "512Mi"
        return True

    out = _edit_yaml(text, change)
    return (out, "512Mi is a starting value. Set it from measured use, or the pod may be killed.") if out else None


@fixes("K8S006")
def _host_namespace(text: str, f: Finding) -> Fix:
    owner, _, key = f.resource.partition("#")

    def change(docs: list[Any]) -> bool:
        for doc in docs:
            for obj in yf.objects(doc) if isinstance(doc, dict) else []:
                if yf.object_name(obj) == owner and (spec := yf.pod_spec(obj)):
                    spec[key] = False
                    return True
        return False

    out = _edit_yaml(text, change)
    return (out, "Expose the pod with a Service if other hosts connect to it on the node address.") if out else None


@fixes("GHA002")
def _permissions(text: str, f: Finding) -> Fix:
    jobs = re.search(r"^jobs:", text, re.M)
    if not jobs:
        return None
    return (f"{text[: jobs.start()]}permissions:\n  contents: read\n\n{text[jobs.start() :]}",
            "Jobs that push, comment or publish need their own permissions block.")


def _edit_task(text: str, name: str, edit: Callable[[dict], bool]) -> str | None:
    def change(docs: list[Any]) -> bool:
        return any(edit(task) for n, task in yf.tasks(docs[0]) if n == name)

    return _edit_yaml(text, change)


@fixes("ANS002")
def _validate_certs(text: str, f: Finding) -> Fix:
    def edit(task: dict) -> bool:
        hits = [a for a in yf.module_args(task) if a.get("validate_certs") is False]
        for args in hits:
            args["validate_certs"] = True
        return bool(hits)

    out = _edit_task(text, f.resource, edit)
    return (out, "Servers with a self-signed certificate need their CA installed on the host.") if out else None


@fixes("ANS003")
def _file_mode(text: str, f: Finding) -> Fix:
    def edit(task: dict) -> bool:
        hits = [a for a in yf.module_args(task) if "mode" in a and yf.world_writable(a["mode"])]
        for args in hits:
            digits = str(args["mode"]) if isinstance(args["mode"], str) else str(int(args["mode"]))
            safe = digits[:-1] + str(int(digits[-1]) & ~2)
            args["mode"] = DoubleQuotedScalarString(safe.zfill(4))
        return bool(hits)

    out = _edit_task(text, f.resource, edit)
    return (out, "Only write access for other users is removed.") if out else None


@fixes("ANS004")
def _no_log(text: str, f: Finding) -> Fix:
    def edit(task: dict) -> bool:
        task["no_log"] = True
        return True

    out = _edit_task(text, f.resource, edit)
    return (out, "Task output is hidden, which also hides error details.") if out else None


# Dockerfile


@fixes("DF001")
def _non_root(text: str, f: Finding) -> Fix:
    ins = instructions(text)
    last_from = max(i for i, x in enumerate(ins) if x.op == "FROM")
    final = ins[last_from + 1 :]
    lines = text.rstrip("\n").split("\n")
    users = [x for x in final if x.op == "USER"]
    note = "Files the process writes must belong to user 10001, and it cannot bind ports below 1024."
    if users:
        lines[users[-1].line - 1] = "USER 10001"
    else:
        start = next((x.line for x in final if x.op in {"CMD", "ENTRYPOINT"}), len(lines) + 1)
        lines.insert(start - 1, "USER 10001")
    return "\n".join(lines) + "\n", note


@fixes("DF003")
def _add_to_copy(text: str, f: Finding) -> Fix:
    index = int(f.resource.partition("#")[2])
    adds = [x for x in instructions(text) if x.op == "ADD"]
    target = adds[index - 1]
    if not plain_add(target.args):
        return None
    lines = text.split("\n")
    lines[target.line - 1] = re.sub(r"(?i)^(\s*)ADD\b", r"\1COPY", lines[target.line - 1])
    return "\n".join(lines), "No change in behavior for local files."
