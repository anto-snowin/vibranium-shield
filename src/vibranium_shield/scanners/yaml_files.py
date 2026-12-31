"""Kubernetes, GitHub Actions and Ansible rules. All three are YAML, told apart by shape."""

from __future__ import annotations

import re
from collections.abc import Iterator
from io import StringIO
from itertools import islice
from pathlib import PurePosixPath
from typing import Any

from ruamel.yaml import YAML

from ..models import Finding
from ..rules import RULES
from ..secrets import is_literal_secret, is_secret_name

_POD_SPEC_PATH = {
    "Pod": ["spec"],
    "CronJob": ["spec", "jobTemplate", "spec", "template", "spec"],
    **{
        k: ["spec", "template", "spec"]
        for k in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "ReplicationController")
    },
}
_UNTRUSTED = re.compile(
    r"\$\{\{[^}]{0,200}github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|discussion|head_commit"
    r"|review_comment|pages|commits)[\w.*\[\]-]*\.(?:title|body|message|ref|label|name|email|page_name))\b[^}]*\}\}"
)
_PR_HEAD = re.compile(r"github\.(?:head_ref|event\.pull_request\.head\.)|refs/pull/")
_FULL_SHA = re.compile(r"@[0-9a-f]{40}$")


def load_all(text: str) -> list[Any]:
    yaml = YAML()  # round-trip loader: safe, and keeps line numbers
    return [d for d in yaml.load_all(StringIO(text)) if d is not None]


def line(node: Any, key: Any = None) -> int:
    try:
        if key is not None and key in node:
            return node.lc.key(key)[0] + 1
        return node.lc.line + 1
    except (AttributeError, KeyError, TypeError):
        return 1


def classify(path: str, docs: list[Any]) -> str | None:
    parts = PurePosixPath(path).parts
    if ".github" in parts and "workflows" in parts:
        return "actions"
    if any(isinstance(d, dict) and "apiVersion" in d and "kind" in d for d in docs):
        return "kubernetes"
    if len(docs) == 1 and isinstance(docs[0], list):
        items = [i for i in docs[0] if isinstance(i, dict)]
        if any("hosts" in i for i in items) or ("tasks" in parts or "handlers" in parts):
            return "ansible"
    return None


def scan_yaml(path: str, text: str) -> Iterator[Finding]:
    docs = load_all(text)
    match classify(path, docs):
        case "kubernetes":
            for doc in docs:
                if isinstance(doc, dict):
                    yield from _kubernetes(path, doc)
        case "actions":
            if docs and isinstance(docs[0], dict):
                yield from _actions(path, docs[0])
        case "ansible":
            yield from _ansible(path, docs[0])


# Kubernetes


def objects(doc: dict) -> Iterator[dict]:
    if doc.get("kind") == "List":
        yield from (i for i in doc.get("items") or [] if isinstance(i, dict))
    else:
        yield doc


def object_name(doc: dict) -> str:
    meta = doc.get("metadata") or {}
    prefix = f"{meta['namespace']}/" if meta.get("namespace") else ""
    return f"{doc.get('kind')}/{prefix}{meta.get('name', 'unnamed')}"


def pod_spec(doc: dict) -> dict | None:
    node: Any = doc
    for key in _POD_SPEC_PATH.get(doc.get("kind", ""), ["\0"]):
        node = node.get(key) if isinstance(node, dict) else None
    return node if isinstance(node, dict) else None


def containers(spec: dict) -> Iterator[dict]:
    for group in ("initContainers", "containers"):
        yield from (c for c in spec.get(group) or [] if isinstance(c, dict))


def mutable_image(image: str) -> bool:
    if "@sha256:" in image:
        return False
    tag = image.rsplit("/", 1)[-1].partition(":")[2]
    return tag in ("", "latest")


def _kubernetes(path: str, doc: dict) -> Iterator[Finding]:
    for obj in objects(doc):
        spec = pod_spec(obj)
        if spec is None:
            continue
        owner = object_name(obj)

        def hit(rule: str, at: int, message: str, suffix: str = "", _o=owner) -> Finding:
            return Finding.build(RULES[rule], path, at, _o + suffix, message)

        for key in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(key) is True:
                yield hit("K8S006", line(spec, key), f"{key} is on.", f"#{key}")
        for vol in spec.get("volumes") or []:
            if isinstance(vol, dict) and "hostPath" in vol:
                yield hit("K8S007", line(vol), "The volume mounts a path from the node.", f"#{vol.get('name')}")

        pod_ctx = spec.get("securityContext") or {}
        for c in containers(spec):
            at, suffix = line(c), f"/{c.get('name', 'unnamed')}"
            ctx = c.get("securityContext") or {}
            if ctx.get("privileged") is True:
                yield hit("K8S001", line(ctx, "privileged"), "The container has full access to the node.", suffix)
            if ctx.get("allowPrivilegeEscalation") is not False:
                yield hit("K8S002", line(ctx, "allowPrivilegeEscalation") if ctx else at,
                          "allowPrivilegeEscalation is not set to false.", suffix)
            non_root = ctx.get("runAsNonRoot", pod_ctx.get("runAsNonRoot"))
            if non_root is not True:
                yield hit("K8S003", at, "runAsNonRoot is not set to true.", suffix)
            image = str(c.get("image", ""))
            if image and mutable_image(image):
                yield hit("K8S004", line(c, "image"), f"{image} can change without a manifest change.", suffix)
            if not ((c.get("resources") or {}).get("limits") or {}).get("memory"):
                yield hit("K8S005", at, "A leak in this container can starve the node.", suffix)
            for env in c.get("env") or []:
                if isinstance(env, dict) and is_secret_name(str(env.get("name", ""))):
                    if is_literal_secret(env.get("value")):
                        yield hit("K8S008", line(env), f"{env['name']} is a literal value.", f"{suffix}#{env['name']}")


# GitHub Actions


def _actions(path: str, doc: dict) -> Iterator[Finding]:
    def hit(rule: str, at: int, message: str, where: str) -> Finding:
        return Finding.build(RULES[rule], path, at, where, message)

    jobs = {k: v for k, v in (doc.get("jobs") or {}).items() if isinstance(v, dict)}
    if "permissions" not in doc and not (jobs and all("permissions" in j for j in jobs.values())):
        yield hit("GHA002", 1, "The token gets the repository's default permissions.", "workflow")

    trigger = doc.get("on", doc.get(True))  # YAML 1.1 loaders read "on" as true
    names = {trigger} if isinstance(trigger, str) else set(trigger or [])
    for job_name, job in jobs.items():
        for i, step in enumerate(job.get("steps") or []):
            if not isinstance(step, dict):
                continue
            where = f"{job_name}#{i}"
            uses = str(step.get("uses", ""))
            if uses and not uses.startswith(("./", "docker://", "actions/", "github/")):
                if not _FULL_SHA.search(uses):
                    yield hit("GHA001", line(step, "uses"), f"{uses} can be changed by its owner.", where)
            if "pull_request_target" in names and uses.startswith("actions/checkout"):
                if _PR_HEAD.search(str((step.get("with") or {}).get("ref", ""))):
                    yield hit("GHA003", line(step), "Pull request code runs with access to secrets.", where)
            if m := _UNTRUSTED.search(str(step.get("run", ""))):
                yield hit("GHA004", line(step, "run"), f"{m.group()} is expanded before the shell runs.", where)


# Ansible

_TASK_LISTS = ("tasks", "pre_tasks", "post_tasks", "handlers", "block", "rescue", "always")


def tasks(node: Any) -> Iterator[tuple[str, dict]]:
    """Every task in a playbook or task file, with a stable name."""
    # The cap stops YAML aliases from expanding a small file into billions of tasks.
    return islice(_tasks(node), 10_000)


def _tasks(node: Any, prefix: str = "") -> Iterator[tuple[str, dict]]:
    for i, item in enumerate(node or []):
        if not isinstance(item, dict):
            continue
        name = f"{prefix}{item.get('name', i)}"
        nested = [k for k in _TASK_LISTS if isinstance(item.get(k), list)]
        for key in nested:
            yield from _tasks(item[key], f"{name}/")
        if not nested and "hosts" not in item:
            yield name, item


def module_args(task: dict) -> Iterator[dict]:
    yield from (v for k, v in task.items() if isinstance(v, dict) and k not in ("vars", "environment"))


def world_writable(mode: Any) -> bool:
    if isinstance(mode, str) and re.fullmatch(r"0?[0-7]{3,4}", mode):
        return bool(int(mode[-1]) & 2)
    # ruamel keeps 0777 as an integer type that prints as written
    return isinstance(mode, int) and not isinstance(mode, bool) and bool(int(str(int(mode))[-1]) & 2)


def _ansible(path: str, doc: list) -> Iterator[Finding]:
    def hit(rule: str, at: int, message: str, where: str) -> Finding:
        return Finding.build(RULES[rule], path, at, where, message)

    for i, play in enumerate(doc):
        if isinstance(play, dict) and "hosts" in play:
            for k, v in (play.get("vars") or {}).items():
                if is_secret_name(str(k)) and is_literal_secret(v):
                    yield hit("ANS001", line(play["vars"], k), f"{k} is a literal value.", f"play{i}.vars.{k}")

    for name, task in tasks(doc):
        handles_secret = False
        for args in module_args(task):
            for k, v in args.items():
                if not is_secret_name(str(k)) or not isinstance(v, str) or not v:
                    continue
                handles_secret = True
                if is_literal_secret(v):
                    yield hit("ANS001", line(args, k), f"{k} is a literal value.", f"{name}.{k}")
            if args.get("validate_certs") is False:
                yield hit("ANS002", line(args, "validate_certs"), "The task accepts any certificate.", name)
            if "mode" in args and world_writable(args["mode"]):
                yield hit("ANS003", line(args, "mode"), f"Mode {args['mode']} lets any user write.", name)
        if handles_secret and task.get("no_log") is not True:
            yield hit("ANS004", line(task), "The secret can appear in Ansible output.", name)
