"""Event schemas v1 (docs/16 sections 2-3): validation used by the agent before chaining and by ingest
(BLK-INGEST-003). Schemas live in packages/blockos_core/schemas/events/ and are frozen at the M5 exit."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema

from . import canonical

EVENT_SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas" / "events"


class EventSchemaError(ValueError):
    """The event does not satisfy its v1 schema (BLK-INGEST-003 at API boundaries)."""


@lru_cache(maxsize=1)
def _validators() -> dict[str, jsonschema.Draft202012Validator]:
    out = {}
    for path in sorted(EVENT_SCHEMA_DIR.glob("*.v1.json")):
        out[path.name.removesuffix(".v1.json")] = jsonschema.Draft202012Validator(
            json.loads(path.read_text(encoding="utf-8"))
        )
    return out


def event_types() -> list[str]:
    return sorted(name for name in _validators() if name != "envelope")


def source_of(event_type: str) -> str:
    schema: dict[str, Any] = _validators()[event_type].schema  # type: ignore[assignment]
    return str(schema["x-blockos-source"])


def _first_error(validator: jsonschema.Draft202012Validator, instance: Any) -> str | None:
    errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.path))
    if not errors:
        return None
    where = "/".join(str(p) for p in errors[0].path) or "(root)"
    return f"{where}: {errors[0].message}"


def validate_envelope(envelope: dict[str, Any]) -> None:
    """Envelope + per-type payload + canonical rules (integers only, NFC, canonical timestamp)."""
    validators = _validators()
    problem = _first_error(validators["envelope"], envelope)
    if problem:
        raise EventSchemaError(f"envelope {problem}")
    event_type = envelope["eventType"]
    problem = _first_error(validators[event_type], envelope["payload"])
    if problem:
        raise EventSchemaError(f"{event_type} payload {problem}")
    if envelope["source"] != source_of(event_type):
        raise EventSchemaError(f"{event_type} must come from source {source_of(event_type)}")
    try:
        canonical.dumps(envelope)  # rejects floats and non-canonical values
        canonical.parse_timestamp(envelope["occurredAt"])
    except ValueError as exc:
        raise EventSchemaError(str(exc)) from exc


def validate_payload(event_type: str, payload: dict[str, Any]) -> None:
    validators = _validators()
    if event_type not in validators or event_type == "envelope":
        raise EventSchemaError(f"unknown event type {event_type}")
    problem = _first_error(validators[event_type], payload)
    if problem:
        raise EventSchemaError(f"{event_type} payload {problem}")
