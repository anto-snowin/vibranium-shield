"""Opens a pull request through the GitHub API, without touching the local working tree."""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path
from typing import Any

import httpx


class GitHubError(RuntimeError):
    pass


def blob_sha(content: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(content) + content, usedforsecurity=False).hexdigest()


def repo_prefix(root: Path) -> str:
    """Path of root inside its git repository, such as "infra/", or "" at the top."""
    folder = root if root.is_dir() else root.parent
    try:
        out = subprocess.run(  # noqa: S603
            ["git", "-C", str(folder), "rev-parse", "--show-prefix"],  # noqa: S607
            capture_output=True, text=True, check=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise GitHubError(f"{folder} is not in a git repository.") from e
    return out.stdout.strip()


class GitHub:
    def __init__(self, repo: str, token: str, transport: httpx.BaseTransport | None = None) -> None:
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
            raise GitHubError("The repository must look like owner/name.")
        self._http = httpx.Client(
            base_url=f"https://api.github.com/repos/{repo}", timeout=30, transport=transport,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"},
        )

    def _call(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            r = self._http.request(method, path, **kwargs)
        except httpx.HTTPError as e:
            raise GitHubError(f"GitHub request failed: {type(e).__name__}") from e
        if r.is_error:
            detail = r.json().get("message", "") if "json" in r.headers.get("content-type", "") else ""
            raise GitHubError(f"GitHub returned {r.status_code} for {method} {path or '/'}: {detail}")
        return r.json()

    def open_pull_request(
        self, originals: dict[str, str], patched: dict[str, str], title: str, body: str, branch: str,
        base: str | None = None,
    ) -> str:
        """Commit the patched files to a new branch and open a pull request. Returns its URL."""
        base = base or self._call("GET", "")["default_branch"]
        parent = self._call("GET", f"/git/ref/heads/{base}")["object"]["sha"]
        base_tree = self._call("GET", f"/git/commits/{parent}")["tree"]["sha"]
        listing = self._call("GET", f"/git/trees/{base_tree}", params={"recursive": "1"})
        remote = {e["path"]: e for e in listing["tree"] if e["type"] == "blob"}

        # The patches were checked against the local files, so those must be what the base branch has.
        stale = [
            p for p in patched
            if p not in remote or remote[p]["sha"] not in (
                blob_sha(originals[p].encode()), blob_sha(originals[p].replace("\n", "\r\n").encode()))
        ]
        if stale:
            raise GitHubError(f"These files differ from {base} on GitHub, so push or pull first: {', '.join(stale)}")

        entries = []
        for path, text in patched.items():
            if remote[path]["sha"] != blob_sha(originals[path].encode()):
                text = text.replace("\n", "\r\n")
            entries.append({"path": path, "mode": remote[path]["mode"], "type": "blob", "content": text})
        tree = self._call("POST", "/git/trees", json={"base_tree": base_tree, "tree": entries})["sha"]
        commit = self._call("POST", "/git/commits", json={"message": title, "tree": tree, "parents": [parent]})["sha"]
        self._call("POST", "/git/refs", json={"ref": f"refs/heads/{branch}", "sha": commit})
        pull = {"title": title, "body": body, "head": branch, "base": base}
        return self._call("POST", "/pulls", json=pull)["html_url"]
