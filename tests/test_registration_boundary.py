"""Bounded native registration reads never skip unfinished work."""

from urllib.parse import parse_qs

import pytest

from work_memory_runtime.capture_authority import CaptureDenied
from work_memory_runtime.native_history import HistoryLimit, registration_boundary
from work_memory_runtime.support import JSONValue


def endpoint(rows: list[dict[str, JSONValue]]):
    """Synthetic native endpoint with newest-first opaque pagination."""

    def read(query: str) -> JSONValue:
        fields = parse_qs(query)
        assert fields["limit"] == ["1"]
        cursor = fields.get("cursor", [None])[0]
        index = int(cursor.removeprefix("opaque-")) if cursor else 0
        page_rows: list[JSONValue] = list(rows[index : index + 1])
        return {
            "data": page_rows,
            "cursor": {
                "next": f"opaque-{index + 1}" if index + 1 < len(rows) else None
            },
        }

    return read


def test_registration_skips_only_configuration_after_completed_turn() -> None:
    rows: list[dict[str, JSONValue]] = [
        {
            "id": "instructions",
            "type": "system",
            "metadata": {"notice": "instructions"},
        },
        {"id": "mode", "type": "agent-switched"},
        {"id": "model", "type": "model-switched"},
        {"id": "completed", "type": "idle"},
        {"id": "old-work", "type": "user"},
    ]
    assert registration_boundary(endpoint(rows)) == "completed"


@pytest.mark.parametrize(
    "kind", ["user", "assistant", "synthetic", "compaction", "unknown", "system"]
)
def test_registration_cannot_skip_work_or_unknown_metadata(kind: str) -> None:
    rows: list[dict[str, JSONValue]] = [
        {"id": "work", "type": kind},
        {"id": "old-idle", "type": "idle"},
    ]
    with pytest.raises(CaptureDenied, match="completed native boundary"):
        registration_boundary(endpoint(rows))


def test_registration_metadata_scan_is_bounded() -> None:
    rows: list[dict[str, JSONValue]] = [
        {"id": f"metadata-{i}", "type": "agent-switched"} for i in range(25)
    ]
    with pytest.raises(HistoryLimit):
        registration_boundary(endpoint(rows))


def test_registration_rejects_repeated_native_cursor() -> None:
    def repeated(_query: str) -> JSONValue:
        return {
            "data": [{"id": "metadata", "type": "agent-switched"}],
            "cursor": {"next": "same"},
        }

    with pytest.raises(CaptureDenied, match="cursor"):
        registration_boundary(repeated)
