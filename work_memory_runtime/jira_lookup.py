"""One operator-approved Jira issue lookup through the existing Jira connector."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from .deployment_config import PilotSelection
    from .project_registry import RegisteredProject
    from .support import Deadline


@dataclass(frozen=True)
class JiraLookup:
    """Launch-scoped Jira approval and credential, retained by the host owner."""

    approval: Path
    revision: str
    python: Path
    adapter: Path
    adapter_revision: str
    endpoint: str
    project: str
    work_project: str
    token: str = field(repr=False)

    @classmethod
    def load(
        cls, path: Path, selection: PilotSelection, inherited: dict[str, str]
    ) -> JiraLookup:
        """Bind the current selection and env credential to private approval bytes.

        Reject malformed or drifted inputs with ValueError/OSError. No Jira request.
        """
        from .deployment_config import private_bytes, private_directory
        from .support import decode_json

        if selection.project_registry is None or any(
            path.is_relative_to(root)
            for root in (selection.vault, selection.project, selection.runs)
        ):
            raise ValueError("Independent Jira lookup approval required")
        raw = private_bytes(path, limit=4096)
        value = decode_json(raw.decode())
        if (
            not isinstance(value, dict)
            or set(value)
            != {
                "selection_revision",
                "python",
                "endpoint",
                "project",
                "work_project",
                "credential_sha256",
            }
            or not all(isinstance(item, str) for item in value.values())
            or value["selection_revision"] != selection.revision
        ):
            raise ValueError("Current closed Jira lookup approval required")
        python = Path(str(value["python"]))
        private_directory(python.parent)
        if not python.is_file() or not os.access(python, os.X_OK):
            raise ValueError("Installed Jira connector interpreter required")
        project = str(value["project"])
        work_project = str(value["work_project"])
        endpoint = str(value["endpoint"])
        url = urlsplit(endpoint)
        if (
            not re.fullmatch(r"[A-Z][A-Z0-9]{1,31}", project)
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", work_project)
            or not endpoint.isascii()
            or any(char.isspace() or ord(char) < 32 for char in endpoint)
            or "\\" in endpoint
            or url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.password is not None
            or url.path not in ("", "/")
            or "?" in endpoint
            or "#" in endpoint
            or url.port == 0
        ):
            raise ValueError("Fixed HTTPS Jira endpoint and exact projects required")
        token = inherited.get("JIRA_PERSONAL_TOKEN", "")
        if (
            selection.credential_env == "JIRA_PERSONAL_TOKEN"
            or not token
            or sha256(token.encode()).hexdigest() != value["credential_sha256"]
        ):
            raise ValueError("Approved Jira credential unavailable or changed")
        adapter = "work_memory_runtime/jira_lookup.py"
        selection.read_source(adapter)
        return cls(
            path,
            sha256(raw).hexdigest(),
            python,
            selection.release / adapter,
            selection.source_revision(adapter),
            endpoint,
            project,
            work_project,
            token,
        )

    def require_current(self) -> None:
        """Check the private approval revision; I/O errors or changes deny."""
        from .deployment_config import private_bytes

        if (
            sha256(private_bytes(self.approval, limit=4096)).hexdigest()
            != self.revision
        ):
            raise ValueError("Jira lookup approval changed")
        if sha256(private_bytes(self.adapter)).hexdigest() != self.adapter_revision:
            raise ValueError("Approved Jira adapter changed")

    def read(
        self,
        request: object,
        deadline: Deadline,
        resolve: Callable[[str], RegisteredProject | None],
    ) -> dict[str, str]:
        """Read one issue for a currently approved native root, or raise on denial.

        request contains an exact issue key and the native session selector. resolve
        revalidates that session before the request and again before releasing data.
        deadline bounds the connector subprocess. Transport errors deny the lookup.
        """
        match request:
            case {"session_id": str(session), "issue_key": str(issue)} if (
                len(request) == 2
            ):
                pass
            case _:
                raise ValueError("Closed Jira issue selector required")
        _require_issue(self.project, issue)
        self.require_current()
        profile = resolve(session)
        if profile is None or profile.key != self.work_project:
            raise ValueError("Jira lookup requires the approved work profile")
        try:
            result = subprocess.run(
                [
                    str(self.python),
                    "-I",
                    "-B",
                    str(self.adapter),
                    self.endpoint,
                    self.project,
                    issue,
                ],
                # The connector recognizes its fixed Data Center host via JIRA_URL.
                env={
                    "LANG": "C.UTF-8",
                    "JIRA_URL": self.endpoint,
                    "JIRA_PERSONAL_TOKEN": self.token,
                },
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=deadline.remaining(),
                check=True,
            )
        except subprocess.SubprocessError as error:
            raise ValueError("Live Jira lookup unavailable") from error
        if len(result.stdout) > 8192:
            raise ValueError("Oversized Jira result")
        value = json.loads(result.stdout)
        if (
            not isinstance(value, dict)
            or set(value) != {"key", "summary", "status", "updated"}
            or not all(isinstance(item, str) for item in value.values())
            or value["key"] != issue
        ):
            raise ValueError("Unexpected Jira result")
        self.require_current()
        if resolve(session) != profile:
            raise ValueError("Jira lookup work profile changed")
        return {**value, "checked_at": datetime.now(UTC).isoformat()}


def _require_issue(project: str, issue: str) -> None:
    """Require the exact approved project prefix and a numeric issue ID."""
    if not re.fullmatch(re.escape(project) + r"-[1-9][0-9]{0,11}", issue):
        raise ValueError("Issue must belong to the approved Jira project")


def _fetch(endpoint: str, project: str, issue: str) -> dict[str, str]:
    """Use the connector transport for one exact project-constrained search."""
    from mcp_atlassian.jira import JiraConfig, JiraFetcher  # ty: ignore[unresolved-import]

    _require_issue(project, issue)
    client = JiraFetcher(
        JiraConfig(
            url=endpoint,
            auth_type="pat",
            timeout=7,
            personal_token=os.environ["JIRA_PERSONAL_TOKEN"],
        )
    )
    # Constrain the query on Jira, including when an old key resolves to a moved issue.
    result = client.jira.jql(
        f'project = "{project}" AND key = "{issue}"',
        fields="summary,status,updated",
        limit=1,
    )
    matches = result["issues"]
    if len(matches) != 1 or matches[0]["key"] != issue:
        raise ValueError("Issue unavailable in the approved Jira project")
    fields = matches[0]["fields"]
    output = {
        "key": issue,
        "summary": fields["summary"],
        "status": fields["status"]["name"],
        "updated": fields["updated"],
    }
    if not all(
        isinstance(item, str) and 0 < len(item) <= 1024 for item in output.values()
    ):
        raise ValueError("Invalid Jira fields")
    return output


if __name__ == "__main__":
    if version("mcp-atlassian") != "0.23.1":
        raise SystemExit("Unsupported Jira connector version")
    print(json.dumps(_fetch(*sys.argv[1:])))
