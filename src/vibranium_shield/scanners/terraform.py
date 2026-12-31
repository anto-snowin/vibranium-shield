"""Terraform rules. Files are checked one directory at a time, because a directory is a module."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..hcl import Block, line_of, parse
from ..models import Finding
from ..rules import RULES
from ..secrets import is_literal_secret, is_secret_name

SENSITIVE_PORTS = {
    22: "SSH", 23: "Telnet", 445: "SMB", 1433: "SQL Server", 2375: "Docker", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB",
}
ANYWHERE = re.compile(r'"(?:0\.0\.0\.0/0|::/0)"')
_WILDCARD_ACTION = re.compile(r'"?Action"?\s*[=:]\s*(?:\[\s*)?"\*(?::\*)?"')
_ALLOW = re.compile(r'"?Effect"?\s*[=:]\s*"Allow"')


def _int(value: str | None) -> int | None:
    value = (value or "").strip('"')
    return int(value) if re.fullmatch(r"-?\d+", value) else None


def exposed_port(block: Block, proto_attr: str = "protocol") -> str | None:
    """Name of the first sensitive port this ingress block covers, or None."""
    lo, hi = _int(block.value("from_port")), _int(block.value("to_port"))
    if (block.value(proto_attr) or "").strip('"') in {"-1", "all"} or (lo, hi) == (-1, -1):
        return "all ports"
    if lo is None or hi is None:
        return None
    if lo == 0 and hi in (0, 65535):
        return "all ports"
    return next((f"{name} ({p})" for p, name in SENSITIVE_PORTS.items() if lo <= p <= hi), None)


def walk(block: Block) -> Iterator[Block]:
    yield block
    for child in block.blocks:
        yield from walk(child)


def ingress_blocks(res: Block) -> Iterator[tuple[Block, list[str], str]]:
    """Blocks of a resource that allow inbound traffic: (block, CIDR attributes, protocol attribute)."""
    kind = res.labels[0]
    if kind == "aws_security_group":
        for b in res.children("ingress"):
            yield b, ["cidr_blocks", "ipv6_cidr_blocks"], "protocol"
    elif kind == "aws_security_group_rule" and (res.value("type") or "") == '"ingress"':
        yield res, ["cidr_blocks", "ipv6_cidr_blocks"], "protocol"
    elif kind == "aws_vpc_security_group_ingress_rule":
        yield res, ["cidr_ipv4", "cidr_ipv6"], "ip_protocol"


def scan_module(files: dict[str, str]) -> Iterator[Finding]:
    parsed = {path: parse(text) for path, text in files.items()}
    resources = [
        (path, b)
        for path, blocks in parsed.items()
        for b in blocks
        if b.type == "resource" and len(b.labels) == 2
    ]
    # Buckets that a public access block in this module refers to.
    guarded = " ".join(
        b.value("bucket") or "" for _, b in resources if b.labels[0] == "aws_s3_bucket_public_access_block"
    )

    for path, res in resources:
        text = files[path]
        kind, name = res.labels

        def hit(rule: str, offset: int, message: str, suffix: str = "", _p=path, _t=text, _r=res) -> Finding:
            return Finding.build(RULES[rule], _p, line_of(_t, offset), _r.address + suffix, message)

        for i, (block, cidrs, proto) in enumerate(ingress_blocks(res)):
            port = exposed_port(block, proto)
            for cidr in cidrs:
                attr = block.attrs.get(cidr)
                if port and attr and ANYWHERE.search(attr.raw):
                    yield hit("TF001", attr.start, f"{port} is reachable from any address.", f"#{i}.{cidr}")

        if kind in {"aws_s3_bucket", "aws_s3_bucket_acl"}:
            acl = res.attrs.get("acl")
            if acl and (acl.literal or "").startswith("public-read"):
                yield hit("TF002", acl.start, f'ACL "{acl.literal}" lets anyone read the bucket.')
        if kind == "aws_s3_bucket" and not re.search(rf"\baws_s3_bucket\.{re.escape(name)}\b", guarded):
            yield hit("TF003", res.start, "No public access block in this module refers to the bucket.")

        if kind == "aws_db_instance":
            # Replicas inherit encryption from their source.
            if res.value("storage_encrypted") in (None, "false") and "replicate_source_db" not in res.attrs:
                yield hit("TF004", res.start, "Database storage, snapshots and logs are stored unencrypted.")
            if res.value("publicly_accessible") == "true":
                yield hit("TF005", res.attrs["publicly_accessible"].start, "The database gets a public address.")

        if kind == "aws_ebs_volume" and res.value("encrypted") in (None, "false"):
            yield hit("TF006", res.start, "The volume is unencrypted unless the account default is on.")

        if kind == "aws_instance":
            options = res.children("metadata_options")
            if not options or options[0].value("http_tokens") != '"required"':
                yield hit("TF009", res.start, "The metadata service answers requests without a session token.")

        if kind.startswith("aws_iam_") and (policy := res.attrs.get("policy")):
            if _WILDCARD_ACTION.search(policy.raw) and _ALLOW.search(policy.raw):
                yield hit("TF008", policy.start, 'An Allow statement uses Action "*".')

    for path, blocks in parsed.items():
        text = files[path]
        for top in blocks:
            if top.type == "data" and top.labels[:1] == ["aws_iam_policy_document"]:
                for i, st in enumerate(top.children("statement")):
                    if '"*"' in (st.value("actions") or "") and st.value("effect") != '"Deny"':
                        yield Finding.build(
                            RULES["TF008"], path, line_of(text, st.attrs["actions"].start),
                            f"{top.address}#{i}", 'An Allow statement uses action "*".',
                        )
            for block in walk(top):
                for attr in block.attrs.values():
                    named = is_secret_name(attr.name)
                    default = top.type == "variable" and attr.name == "default" and is_secret_name(top.labels[0])
                    if (named or default) and is_literal_secret(attr.literal):
                        yield Finding.build(
                            RULES["TF007"], path, line_of(text, attr.start), f"{top.address}.{attr.name}",
                            f"{attr.name} is a literal value in source control.",
                        )
