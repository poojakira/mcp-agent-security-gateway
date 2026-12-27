"""Shared unambiguous JSON decoder for gateway boundaries."""

import json
import math
from typing import Any, NoReturn


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _invalid(_: str) -> NoReturn:
    raise ValueError("Non-finite number")


def _finite(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        _invalid(value)
    return number


def decode(value: bytes | str) -> Any:
    if isinstance(value, bytes):
        value = value.decode("utf-8")
    return json.loads(
        value, object_pairs_hook=_unique, parse_constant=_invalid, parse_float=_finite
    )
