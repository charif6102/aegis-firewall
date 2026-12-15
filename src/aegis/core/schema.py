"""Compiled JSON Schema validators, cached.

``jsonschema.validate`` re-checks the schema and builds a new validator on every call; profiling
showed that was ~60% of the CPU of a run. Here each distinct schema is checked and compiled once.
Errors are the same as ``jsonschema.validate``: ``SchemaError`` for a bad schema, and the
``best_match`` ``ValidationError`` for a bad instance.
"""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

import jsonschema
from jsonschema.exceptions import best_match
from jsonschema.protocols import Validator


@lru_cache(maxsize=2048)
def _compiled(canonical: str) -> Validator:
    schema = json.loads(canonical)
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema)


def compiled(schema: dict[str, Any]) -> Validator:
    return _compiled(json.dumps(schema, sort_keys=True, separators=(",", ":")))


def validate(instance: Any, schema: dict[str, Any]) -> None:
    err = best_match(compiled(schema).iter_errors(instance))
    if err is not None:
        raise err
