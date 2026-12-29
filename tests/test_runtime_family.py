"""Exact release pins and genuine obsolete-artifact denial, never upgrade approval."""

import re
from pathlib import Path

import pytest

from work_memory_runtime.deployment import _verify_executable
from work_memory_runtime.deployment_config import (
    runtime_artifact,
)


@pytest.mark.parametrize(
    ("version", "prefix"),
    [("2.2.7", "candidate"), ("2.4.3", "previous"), ("2.4.4", "installed")],
)
def test_python_and_ui_release_pins_match_exactly(version: str, prefix: str) -> None:
    """TS pins must match the reviewed Python release, not ambient PATH."""
    source = (
        Path(__file__).parent.parent / "background/capture-client/tui.tsx"
    ).read_text()
    runtime = runtime_artifact(version)
    expected = {
        prefix + "Family": '"' + runtime.family + '"',
        prefix + "ExecutableDigest": '"' + runtime.sha256 + '"',
        prefix + "ExecutableBytes": str(runtime.size),
    }
    for name, value in expected.items():
        assert re.findall(r"const " + name + r" = ([^\n]+)", source) == [value]
    assert (
        f'"{version}": {{family: {prefix}Family, '
        f"digest: {prefix}ExecutableDigest, size: {prefix}ExecutableBytes}}" in source
    )


def test_verified_official227_artifact_passes_exact_preflight() -> None:
    """The downloaded official binary passes without starting a service."""
    _verify_executable(Path("/tmp/opencode/vault-spec-1/227-pilot/official/opencode"))


def test_genuine226_artifact_cannot_be_selected_as227() -> None:
    """Preserved genuine 2.2.6 bytes remain evidence, never an admitted fallback."""
    with pytest.raises(ValueError, match="reviewed executable"):
        _verify_executable(
            Path(
                "/tmp/opencode/vault-spec-1/support226-artifacts/official/opencode-linux-x64/opencode"
            )
        )
