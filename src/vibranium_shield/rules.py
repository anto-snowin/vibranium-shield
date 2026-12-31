"""Rule metadata. Detection lives in scanners/, automatic fixes in fixers.py."""

from __future__ import annotations

from .models import Rule, Severity, Stride

C, H, M, L = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW
S = Stride


def _r(id_: str, title: str, sev: Severity, stride: Stride, fix: str, *standards: str) -> Rule:
    return Rule(id=id_, title=title, severity=sev, stride=stride, remediation=fix, standards=list(standards))


RULES: dict[str, Rule] = {
    r.id: r
    for r in [
        # Terraform (AWS)
        _r("TF001", "Sensitive port open to the internet", C, S.ELEVATION,
           "Limit ingress to a private range or a bastion.",
           "nist-sc-7", "owasp-a02", "sonar-tf-s6321"),
        _r("TF002", "Public S3 bucket ACL", C, S.INFO_DISCLOSURE,
           "Use a private ACL and serve public content through a CDN.",
           "nist-ac-3", "owasp-a01", "sonar-tf-s6265"),
        _r("TF003", "S3 bucket has no public access block", M, S.INFO_DISCLOSURE,
           "Add an aws_s3_bucket_public_access_block with all four settings on.",
           "nist-ac-3", "owasp-a02", "sonar-tf-s6281"),
        _r("TF004", "RDS storage is not encrypted", H, S.INFO_DISCLOSURE,
           "Set storage_encrypted = true.", "nist-sc-28", "owasp-a04", "sonar-tf-s6303"),
        _r("TF005", "RDS instance is publicly accessible", C, S.INFO_DISCLOSURE,
           "Set publicly_accessible = false.", "nist-sc-7", "owasp-a02", "sonar-tf-s6329"),
        _r("TF006", "EBS volume is not encrypted", H, S.INFO_DISCLOSURE,
           "Set encrypted = true.", "nist-sc-28", "owasp-a04", "sonar-tf-s6275"),
        _r("TF007", "Hardcoded credential in Terraform", C, S.SPOOFING,
           "Move the value to a sensitive variable or a secrets manager, then rotate it.",
           "nist-ia-5", "owasp-a07", "owasp-cicd-6"),
        _r("TF008", "IAM policy grants every action", H, S.ELEVATION,
           "List only the actions and resources the workload needs.",
           "nist-ac-6", "owasp-a01", "sonar-tf-s6302"),
        _r("TF009", "EC2 instance allows IMDSv1", M, S.SPOOFING,
           "Require session tokens with metadata_options { http_tokens = \"required\" }.",
           "nist-ac-3", "owasp-a02"),
        # Kubernetes
        _r("K8S001", "Privileged container", C, S.ELEVATION,
           "Set securityContext.privileged to false.",
           "nist-ac-6", "owasp-k01", "sonar-k8s-s6428"),
        _r("K8S002", "Privilege escalation is allowed", H, S.ELEVATION,
           "Set securityContext.allowPrivilegeEscalation to false.",
           "nist-ac-6", "owasp-k01", "sonar-k8s-s6430"),
        _r("K8S003", "Container may run as root", M, S.ELEVATION,
           "Set securityContext.runAsNonRoot to true and use an image with a non-root user.",
           "nist-ac-6", "owasp-k01"),
        _r("K8S004", "Mutable image tag", M, S.TAMPERING,
           "Pin the image to a version tag or a digest.",
           "nist-cm-2", "owasp-a03", "sonar-k8s-s6596"),
        _r("K8S005", "No memory limit", M, S.DENIAL,
           "Set resources.limits.memory.", "nist-sc-6", "owasp-k01", "sonar-k8s-s6864"),
        _r("K8S006", "Pod shares a host namespace", H, S.ELEVATION,
           "Turn off hostNetwork, hostPID and hostIPC.",
           "nist-sc-7", "owasp-k01", "sonar-k8s-s6431"),
        _r("K8S007", "hostPath volume", H, S.ELEVATION,
           "Use a PersistentVolumeClaim, emptyDir or ConfigMap instead.",
           "nist-ac-6", "owasp-k01"),
        _r("K8S008", "Secret in a plain environment value", C, S.INFO_DISCLOSURE,
           "Read the value from a Secret with secretKeyRef, then rotate it.",
           "nist-ia-5", "owasp-k08"),
        # Dockerfile
        _r("DF001", "Image runs as root", H, S.ELEVATION,
           "Add a non-root USER before the entrypoint.",
           "nist-ac-6", "owasp-docker", "sonar-docker-s6471"),
        _r("DF002", "Mutable base image", M, S.TAMPERING,
           "Pin the base image to a version tag or a digest.",
           "nist-cm-2", "owasp-a03", "sonar-docker-s6596"),
        _r("DF003", "ADD used for local files", L, S.TAMPERING,
           "Use COPY, which never fetches URLs or unpacks archives.", "nist-cm-7", "owasp-docker"),
        _r("DF004", "Secret in ENV or ARG", C, S.INFO_DISCLOSURE,
           "Use a build secret mount or inject the value at run time, then rotate it.",
           "nist-ia-5", "owasp-docker", "sonar-docker-s6472"),
        _r("DF005", "Remote script piped to a shell", H, S.TAMPERING,
           "Download the file, verify its checksum, then run it.", "nist-si-7", "owasp-cicd-9"),
        # GitHub Actions
        _r("GHA001", "Third-party action not pinned to a commit", M, S.TAMPERING,
           "Pin the action to a full commit SHA.", "nist-cm-14", "owasp-cicd-3"),
        _r("GHA002", "Workflow does not limit token permissions", M, S.ELEVATION,
           "Declare a top-level permissions block with read-only access.", "nist-ac-6", "owasp-cicd-5"),
        _r("GHA003", "Untrusted code checked out with privileged trigger", C, S.ELEVATION,
           "Use pull_request, or do not check out the pull request head under pull_request_target.",
           "nist-si-7", "owasp-cicd-4"),
        _r("GHA004", "Untrusted input expanded in a shell script", C, S.TAMPERING,
           "Pass the value through env and quote the shell variable.", "owasp-a05", "owasp-cicd-4"),
        # Ansible
        _r("ANS001", "Plaintext secret in playbook", C, S.INFO_DISCLOSURE,
           "Store the value in Ansible Vault or a secrets manager, then rotate it.",
           "nist-ia-5", "owasp-a07"),
        _r("ANS002", "TLS certificate validation is off", H, S.SPOOFING,
           "Set validate_certs to true.", "nist-sc-8", "owasp-a04"),
        _r("ANS003", "World-writable file mode", H, S.TAMPERING,
           "Remove write access for other users.", "nist-ac-6", "owasp-a01"),
        _r("ANS004", "Task that handles a secret can log it", M, S.INFO_DISCLOSURE,
           "Set no_log to true on the task.", "nist-ia-5", "owasp-a02"),
    ]
}
