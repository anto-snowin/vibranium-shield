# Vibranium Shield

Vibranium Shield finds misconfigurations in infrastructure code, writes fixes, checks each fix, and
opens a pull request for you to review. It reads Terraform (AWS), Kubernetes, Dockerfile, Ansible and
GitHub Actions files.

It never merges and never applies anything to your infrastructure.

## Quick start

Needs Python 3.12 or later.

```sh
git clone https://github.com/anto-snowin/vibranium-shield
cd vibranium-shield
python -m venv .venv
.venv/bin/pip install -e ".[dev]"      # Windows: .venv\Scripts\pip install -e ".[dev]"
.venv/bin/vshield fix examples/insecure
```

The last command shows fixes for a deliberately insecure sample and changes nothing.

## Commands

| Command | What it does |
| --- | --- |
| `vshield scan [path]` | Lists findings. Exits with 1 for high or critical findings, or for a file it could not read. Change the limit with `--fail-on`. Use `--format sarif` for GitHub code scanning. |
| `vshield fix [path]` | Shows validated fixes. Add `--write` to update the files, or `--pr owner/repo` to open a pull request. |
| `vshield drift plan.json` | Reports resources that changed outside Terraform. |
| `vshield threat-model [path]` | Writes a STRIDE threat model that links each threat to a line of code. |
| `vshield lineage [verify]` | Lists past runs, or checks that the audit trail was not changed. |
| `vshield models` | Lists the models your Nebius key can use. |
| `vshield serve` | Runs the API and dashboard at http://127.0.0.1:8000. |

To make a plan for `drift`:

```sh
terraform plan -out plan.tfplan
terraform show -json plan.tfplan > plan.json
```

## How a fix is made

1. **Scan.** 30 rules check the files. No model is involved, so results are repeatable.
2. **Retrieve.** A BM25 search finds matching guidance in 40 short notes on OWASP, NIST SP 800-53 and SonarQube rules.
3. **Propose.** 19 rules have a built-in fix. For the others, an open-weights model on Nebius proposes small text edits as structured JSON.
4. **Validate.** The patched file must parse, the finding must be gone, no new finding may appear, and no resource, container, step or task may be missing. A model gets three attempts, with the failed checks as feedback.
5. **Record.** The finding, diff, model, checks and sources go into a hash-chained SQLite log.
6. **Review.** The pull request lists each fix with a note on what it can break.

Validation shows that a patch meets the rules. It cannot show that your service still works, so read the
review notes. For example, encrypting an existing database makes Terraform replace it.

## Settings

Set these as environment variables. [.env.example](.env.example) lists them all.

| Variable | Purpose |
| --- | --- |
| `NEBIUS_API_KEY` | Turns on model fixes. Without it, only built-in fixes are used. |
| `VSHIELD_MODELS` | Models to try in order, separated by commas. |
| `GITHUB_TOKEN` | Needed for `--pr`. |
| `VSHIELD_API_TOKEN` | Required when the server listens on a public address. |
| `VSHIELD_DB` | Audit trail file. The default is `.vibranium/lineage.db`. |

## Security

- Secrets it recognizes are replaced with placeholders before a file is sent to a model, stored or shown. It recognizes them by name and by common key formats, so a secret under an unusual name can be missed.
- The model has no tools. It returns edits to one file, and those edits are treated as untrusted.
- The API accepts file contents, not paths. Without a token it only answers this computer.
- The hash chain shows edits to the log, but someone who can replace the whole database can rebuild it. Pull requests include the latest hash as an outside copy.

## Deploy

```sh
docker build -t vibranium-shield .
docker run -p 8000:8000 -e VSHIELD_API_TOKEN=... -e NEBIUS_API_KEY=... -v vshield:/data vibranium-shield
```

For Kubernetes, follow the comment at the top of [deploy/k8s/vibranium-shield.yaml](deploy/k8s/vibranium-shield.yaml).

## Develop

```sh
pytest
ruff check .
python scripts/benchmark.py 50
```

On a Windows 11 development PC, the benchmark checked 50 generated services (100 Terraform and Kubernetes
files, 98 KB) in a median of 465 ms. This is rule evaluation only; model calls take longer.

| Path | Contents |
| --- | --- |
| `src/vibranium_shield/scanners/` | Detection, one module per file type |
| `src/vibranium_shield/fixers.py` | Built-in fixes |
| `src/vibranium_shield/remediation.py` | Validation and the fix loop |
| `src/vibranium_shield/llm.py` | Nebius client |
| `src/vibranium_shield/knowledge.json` | Guidance used for retrieval |
