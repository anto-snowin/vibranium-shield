# Vibranium Shield

## Inspiration

Modern cloud-native deployment pipelines move extremely fast, but security checks often remain reactive bottlenecks. We wanted to build an intelligent agent on open infrastructure that checks DevSecOps pipelines, detects infrastructure drift, and writes fixes for vulnerabilities without slowing down engineering workflows.

## What it does

Vibranium Shield is an autonomous DevSecOps guardian. It scans infrastructure-as-code (Terraform, Ansible), Kubernetes manifests, Dockerfiles and GitHub Actions workflows. When it finds a misconfiguration, it writes a fix, checks that fix, and opens a pull request with precise code changes and review notes. It also reports Terraform drift and generates a STRIDE threat model in which every threat links to the line that causes it.

## How we built it

- **Inference and models:** Open-weights models such as Qwen, served by Nebius over an OpenAI-compatible API and called through LangChain. They handle the fixes that need context, and return structured JSON edits.
- **Security and RAG engine:** A retrieval step finds matching guidance from OWASP, NIST SP 800-53 and SonarQube rules. The guidance goes into the model's prompt and is cited next to each fix.
- **Patch validation:** Every patch, whether from a rule or a model, must parse, remove the finding, add no new findings and delete nothing. Failed checks go back to the model as feedback.
- **Control layer:** A FastAPI dashboard and a developer CLI show the full lineage of each patch.

## Challenges we ran into

Balancing fast pipeline scanning with LLM reasoning was our biggest hurdle. We split the work: deterministic rules do the scanning, and a model is called only for findings that have no built-in fix. Making model output safe for automated pull requests took strict JSON schemas, edits that must match the file exactly, and independent validation.

## Accomplishments that we're proud of

- Sub-second policy evaluation: a median of 465 ms for 100 Terraform and Kubernetes files across 50 generated services, on a development PC.
- An auditable, tamper-evident decision trail, so developers can review generated fixes before merge.
- Secrets that Vibranium Shield recognizes are removed from files before they reach a model.

## What we learned

A model is most useful in this kind of agent when it does not have the last word. Pairing open-weights models with deterministic checks gives fixes that developers can trust enough to review quickly.

## What's next for Vibranium Shield

- Real-time runtime threat mitigation across live Kubernetes clusters.
- Native webhook integrations for GitHub Actions, GitLab CI and Bitbucket.
- More Terraform providers beyond AWS.

## Built with

devsecops, docker, fastapi, kubernetes, langchain, nebius-ai-cloud, python, terraform
