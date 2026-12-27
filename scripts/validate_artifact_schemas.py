#!/usr/bin/env python3
"""Self-contained Python stdlib JSON Schema Draft 2020-12 validator for Ordinality artifacts.

Designed to run completely offline with zero third-party dependencies (`python3 -S`
compatible) on Linux, macOS, and Windows CI runners.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any, TextIO

_MISSING = object()

DRAFT_2020_12_SCHEMA_URI = "https://json-schema.org/draft/2020-12/schema"

VALID_JSON_TYPES = frozenset(
    {"object", "array", "string", "integer", "number", "boolean", "null"}
)

ANNOTATION_KEYWORDS = frozenset(
    {
        "$schema",
        "$id",
        "$defs",
        "$comment",
        "title",
        "description",
        "default",
        "deprecated",
        "readOnly",
        "writeOnly",
        "examples",
    }
)

IMPLEMENTED_VALIDATION_KEYWORDS = frozenset(
    {
        "$ref",
        "type",
        "const",
        "enum",
        "maximum",
        "exclusiveMaximum",
        "minimum",
        "exclusiveMinimum",
        "maxLength",
        "minLength",
        "pattern",
        "items",
        "maxItems",
        "minItems",
        "uniqueItems",
        "properties",
        "additionalProperties",
        "propertyNames",
        "required",
        "allOf",
        "anyOf",
        "oneOf",
        "not",
    }
)

SUPPORTED_DRAFT_2020_12_KEYWORDS = (
    ANNOTATION_KEYWORDS | IMPLEMENTED_VALIDATION_KEYWORDS
)

UNSUPPORTED_DRAFT_2020_12_KEYWORDS = frozenset(
    {
        "$anchor",
        "$dynamicRef",
        "$dynamicAnchor",
        "$vocabulary",
        "multipleOf",
        "format",
        "prefixItems",
        "contains",
        "maxContains",
        "minContains",
        "patternProperties",
        "dependentRequired",
        "dependentSchemas",
        "maxProperties",
        "minProperties",
        "if",
        "then",
        "else",
        "unevaluatedItems",
        "unevaluatedProperties",
    }
)

KNOWN_DRAFT_2020_12_KEYWORDS = (
    SUPPORTED_DRAFT_2020_12_KEYWORDS | UNSUPPORTED_DRAFT_2020_12_KEYWORDS
)


class SchemaError(ValueError):
    """Raised when a schema document itself is malformed or violates Draft 2020-12."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise SchemaError(f"duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def loads_json_strict(text: str) -> Any:
    """Parse JSON while rejecting duplicate object keys."""
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys)


def load_json_strict(path: Path) -> Any:
    """Load a UTF-8 JSON file while rejecting duplicate object keys."""
    return loads_json_strict(path.read_text(encoding="utf-8"))


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if _is_number(left) and _is_number(right):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _json_equal(a, b) for a, b in zip(left, right, strict=False)
        )
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _json_equal(left[k], right[k]) for k in left
        )
    return left == right


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return _is_int(value) or (
            isinstance(value, float) and value.is_integer()
        )
    if expected == "number":
        return _is_number(value)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    raise SchemaError(f"unsupported JSON Schema type: {expected!r}")


def resolve_pointer(root: Any, ref: str) -> Any:
    """Resolve an internal JSON Pointer (`#/...`) within `root`."""
    if ref == "#":
        return root
    if not ref.startswith("#/"):
        raise SchemaError(f"unsupported non-local $ref: {ref!r}")
    current = root
    for raw_token in ref[2:].split("/"):
        token = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and token in current:
            current = current[token]
        elif isinstance(current, list):
            try:
                index = int(token)
                current = current[index]
            except (ValueError, IndexError) as exc:
                raise SchemaError(f"unresolvable $ref pointer {ref!r}") from exc
        else:
            raise SchemaError(f"unresolvable $ref pointer {ref!r}")
    return current


def validate_metaschema(schema: Any, source: str = "<schema>") -> list[str]:
    """Validate that `schema` conforms to Draft 2020-12 structural rules."""
    errors: list[str] = []
    if not isinstance(schema, dict):
        return [f"{source}: root schema must be a JSON object"]

    if schema.get("$schema") != DRAFT_2020_12_SCHEMA_URI:
        errors.append(
            f"{source}: $schema must be {DRAFT_2020_12_SCHEMA_URI!r}, "
            f"got {schema.get('$schema')!r}"
        )
    schema_id = schema.get("$id")
    if not isinstance(schema_id, str) or not schema_id:
        errors.append(f"{source}: $id must be a non-empty string")
    title = schema.get("title")
    if not isinstance(title, str) or not title:
        errors.append(f"{source}: title must be a non-empty string")

    _validate_schema_node(schema, schema, source, errors)
    return errors


def _validate_schema_node(
    node: Any, root: dict[str, Any], path: str, errors: list[str]
) -> None:
    if isinstance(node, bool):
        return
    if not isinstance(node, dict):
        errors.append(f"{path}: schema must be an object or boolean")
        return

    for key in node:
        if key in UNSUPPORTED_DRAFT_2020_12_KEYWORDS:
            errors.append(
                f"{path}: unsupported Draft 2020-12 keyword {key!r} "
                "(not enforced by this validator)"
            )
        elif key not in SUPPORTED_DRAFT_2020_12_KEYWORDS:
            errors.append(f"{path}: unknown Draft 2020-12 keyword {key!r}")

    if "$ref" in node:
        ref = node["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#"):
            errors.append(f"{path}.$ref: must be a local JSON Pointer string")
        else:
            try:
                target = resolve_pointer(root, ref)
                if not isinstance(target, (dict, bool)):
                    errors.append(f"{path}.$ref: target {ref!r} is not a schema")
            except SchemaError as exc:
                errors.append(f"{path}.$ref: {exc}")

    if "type" in node:
        raw_type = node["type"]
        if isinstance(raw_type, str):
            if raw_type not in VALID_JSON_TYPES:
                errors.append(f"{path}.type: invalid type {raw_type!r}")
        elif isinstance(raw_type, list) and raw_type:
            seen: set[str] = set()
            for item in raw_type:
                if not isinstance(item, str) or item not in VALID_JSON_TYPES:
                    errors.append(f"{path}.type: invalid type entry {item!r}")
                elif item in seen:
                    errors.append(f"{path}.type: duplicate type entry {item!r}")
                else:
                    seen.add(item)
        else:
            errors.append(f"{path}.type: must be a type string or non-empty list")

    if "enum" in node:
        if not isinstance(node["enum"], list) or not node["enum"]:
            errors.append(f"{path}.enum: must be a non-empty array")

    if "required" in node:
        req = node["required"]
        if not isinstance(req, list) or not all(isinstance(k, str) for k in req):
            errors.append(f"{path}.required: must be an array of strings")
        elif len(set(req)) != len(req):
            errors.append(f"{path}.required: contains duplicate property names")

    for map_kw in ("properties", "$defs"):
        if map_kw in node:
            mapping = node[map_kw]
            if not isinstance(mapping, dict):
                errors.append(f"{path}.{map_kw}: must be an object")
            else:
                for sub_key, sub_schema in mapping.items():
                    _validate_schema_node(
                        sub_schema, root, f"{path}.{map_kw}.{sub_key}", errors
                    )

    for sub_kw in ("items", "additionalProperties", "not", "propertyNames"):
        if sub_kw in node:
            _validate_schema_node(node[sub_kw], root, f"{path}.{sub_kw}", errors)

    for list_kw in ("oneOf", "anyOf", "allOf"):
        if list_kw in node:
            sub_list = node[list_kw]
            if not isinstance(sub_list, list) or not sub_list:
                errors.append(f"{path}.{list_kw}: must be a non-empty array")
            else:
                for idx, sub_schema in enumerate(sub_list):
                    _validate_schema_node(
                        sub_schema, root, f"{path}.{list_kw}[{idx}]", errors
                    )

    for nonneg_kw in ("minLength", "maxLength", "minItems", "maxItems"):
        if nonneg_kw in node:
            val = node[nonneg_kw]
            if not _is_int(val) or val < 0:
                errors.append(f"{path}.{nonneg_kw}: must be a nonnegative integer")

    if (
        "minLength" in node
        and "maxLength" in node
        and _is_int(node["minLength"])
        and _is_int(node["maxLength"])
        and node["minLength"] > node["maxLength"]
    ):
        errors.append(f"{path}: minLength exceeds maxLength")

    if (
        "minItems" in node
        and "maxItems" in node
        and _is_int(node["minItems"])
        and _is_int(node["maxItems"])
        and node["minItems"] > node["maxItems"]
    ):
        errors.append(f"{path}: minItems exceeds maxItems")

    for num_kw in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        if num_kw in node and not _is_number(node[num_kw]):
            errors.append(f"{path}.{num_kw}: must be a number")

    if "pattern" in node:
        pat = node["pattern"]
        if not isinstance(pat, str):
            errors.append(f"{path}.pattern: must be a string")
        else:
            try:
                re.compile(pat)
            except re.error as exc:
                errors.append(f"{path}.pattern: invalid regex {pat!r}: {exc}")


def validate_instance(
    instance: Any,
    schema: Any,
    root: Any | None = None,
    path: str = "$",
) -> list[str]:
    """Validate `instance` against Draft 2020-12 `schema`. Returns a list of errors."""
    if root is None:
        root = schema
    return _validate_instance(
        instance,
        schema,
        root,
        path,
        {},
        {},
        check_keywords=True,
    )


def _validate_instance(
    instance: Any,
    schema: Any,
    root: Any,
    path: str,
    ref_cache: dict[str, Any],
    pattern_cache: dict[str, re.Pattern[str]],
    *,
    check_keywords: bool,
) -> list[str]:
    if isinstance(schema, bool):
        return [] if schema else [f"{path}: rejected by false schema"]
    if not isinstance(schema, dict):
        return [f"{path}: invalid schema node {schema!r}"]

    errors: list[str] = []

    if check_keywords:
        for key in schema:
            if key in UNSUPPORTED_DRAFT_2020_12_KEYWORDS:
                errors.append(
                    f"{path}: unsupported Draft 2020-12 keyword {key!r} "
                    "(not enforced by this validator)"
                )
            elif key not in SUPPORTED_DRAFT_2020_12_KEYWORDS:
                errors.append(f"{path}: unknown Draft 2020-12 keyword {key!r}")

    if "$ref" in schema:
        ref = schema["$ref"]
        target = ref_cache.get(ref, _MISSING)
        if target is _MISSING:
            target = resolve_pointer(root, ref)
            ref_cache[ref] = target
        errors.extend(
            _validate_instance(
                instance,
                target,
                root,
                path,
                ref_cache,
                pattern_cache,
                check_keywords=check_keywords,
            )
        )

    if "type" in schema:
        expected = schema["type"]
        if isinstance(expected, str):
            matched_type = _matches_type(instance, expected)
        else:
            matched_type = False
            for t in expected:
                if _matches_type(instance, t):
                    matched_type = True
                    break
        if not matched_type:
            errors.append(
                f"{path}: expected type {expected!r}, got {type(instance).__name__}"
            )

    if "const" in schema:
        if not _json_equal(instance, schema["const"]):
            errors.append(
                f"{path}: expected const {schema['const']!r}, got {instance!r}"
            )

    if "enum" in schema:
        matched_enum = False
        for candidate in schema["enum"]:
            if _json_equal(instance, candidate):
                matched_enum = True
                break
        if not matched_enum:
            errors.append(
                f"{path}: value {instance!r} not in enum {schema['enum']!r}"
            )

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(
                f"{path}: string length {len(instance)} < minLength {schema['minLength']}"
            )
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(
                f"{path}: string length {len(instance)} > maxLength {schema['maxLength']}"
            )
        if "pattern" in schema:
            pat = schema["pattern"]
            compiled = pattern_cache.get(pat)
            if compiled is None:
                compiled = re.compile(pat)
                pattern_cache[pat] = compiled
            if compiled.search(instance) is None:
                errors.append(
                    f"{path}: string {instance!r} does not match pattern {pat!r}"
                )

    if _is_number(instance):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: value {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: value {instance} > maximum {schema['maximum']}")
        if "exclusiveMinimum" in schema and instance <= schema["exclusiveMinimum"]:
            errors.append(
                f"{path}: value {instance} <= exclusiveMinimum {schema['exclusiveMinimum']}"
            )
        if "exclusiveMaximum" in schema and instance >= schema["exclusiveMaximum"]:
            errors.append(
                f"{path}: value {instance} >= exclusiveMaximum {schema['exclusiveMaximum']}"
            )

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(
                f"{path}: array length {len(instance)} < minItems {schema['minItems']}"
            )
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(
                f"{path}: array length {len(instance)} > maxItems {schema['maxItems']}"
            )
        if schema.get("uniqueItems"):
            for i in range(len(instance)):
                for j in range(i + 1, len(instance)):
                    if _json_equal(instance[i], instance[j]):
                        errors.append(
                            f"{path}: duplicate array items at indices {i} and {j}"
                        )
                        break
        if "items" in schema:
            item_schema = schema["items"]
            for idx, item in enumerate(instance):
                errors.extend(
                    _validate_instance(
                        item,
                        item_schema,
                        root,
                        f"{path}[{idx}]",
                        ref_cache,
                        pattern_cache,
                        check_keywords=check_keywords,
                    )
                )

    if isinstance(instance, dict):
        if "required" in schema:
            for req_key in schema["required"]:
                if req_key not in instance:
                    errors.append(f"{path}: missing required property {req_key!r}")

        props = schema.get("properties", {})
        for key, prop_schema in props.items():
            if key in instance:
                errors.extend(
                    _validate_instance(
                        instance[key],
                        prop_schema,
                        root,
                        f"{path}.{key}",
                        ref_cache,
                        pattern_cache,
                        check_keywords=check_keywords,
                    )
                )

        if "propertyNames" in schema:
            prop_names_schema = schema["propertyNames"]
            for key in instance:
                errors.extend(
                    _validate_instance(
                        key,
                        prop_names_schema,
                        root,
                        f"{path}.<propertyName:{key!r}>",
                        ref_cache,
                        pattern_cache,
                        check_keywords=check_keywords,
                    )
                )

        if "additionalProperties" in schema:
            addl = schema["additionalProperties"]
            for key, value in instance.items():
                if key in props:
                    continue
                if addl is False:
                    errors.append(f"{path}: unexpected additional property {key!r}")
                elif isinstance(addl, dict):
                    errors.extend(
                        _validate_instance(
                            value,
                            addl,
                            root,
                            f"{path}.{key}",
                            ref_cache,
                            pattern_cache,
                            check_keywords=check_keywords,
                        )
                    )

    if "allOf" in schema:
        for idx, sub in enumerate(schema["allOf"]):
            sub_errors = _validate_instance(
                instance,
                sub,
                root,
                path,
                ref_cache,
                pattern_cache,
                check_keywords=check_keywords,
            )
            if sub_errors:
                errors.extend(f"{path} (allOf[{idx}]): {e}" for e in sub_errors)

    if "anyOf" in schema:
        matched_any = False
        for sub in schema["anyOf"]:
            if not _validate_instance(
                instance,
                sub,
                root,
                path,
                ref_cache,
                pattern_cache,
                check_keywords=check_keywords,
            ):
                matched_any = True
                break
        if not matched_any:
            errors.append(f"{path}: instance did not match any branch in anyOf")

    if "oneOf" in schema:
        matched = 0
        for sub in schema["oneOf"]:
            if not _validate_instance(
                instance,
                sub,
                root,
                path,
                ref_cache,
                pattern_cache,
                check_keywords=check_keywords,
            ):
                matched += 1
        if matched != 1:
            errors.append(
                f"{path}: instance matched {matched} branches in oneOf (expected exactly 1)"
            )

    if "not" in schema:
        if not _validate_instance(
            instance,
            schema["not"],
            root,
            path,
            ref_cache,
            pattern_cache,
            check_keywords=check_keywords,
        ):
            errors.append(f"{path}: instance unexpectedly matched `not` schema")

    return errors


_CachedSchemaEntry = tuple[
    Any | None,
    dict[str, Any],
    dict[str, re.Pattern[str]],
    list[str],
]


def _load_cached_schema(
    schema_raw: str,
    schema_cache: dict[Path, _CachedSchemaEntry],
) -> _CachedSchemaEntry:
    """Load and metaschema-validate `schema_raw`, caching by resolved path."""
    try:
        resolved = Path(schema_raw).resolve()
    except (OSError, ValueError) as exc:
        return None, {}, {}, [f"schema load error ({schema_raw}): {exc}"]

    cached = schema_cache.get(resolved)
    if cached is not None:
        return cached

    try:
        schema = load_json_strict(resolved)
    except (OSError, SchemaError, json.JSONDecodeError) as exc:
        result: _CachedSchemaEntry = (
            None,
            {},
            {},
            [f"schema load error ({schema_raw}): {exc}"],
        )
        schema_cache[resolved] = result
        return result

    meta_errors = validate_metaschema(schema, source=schema_raw)
    if meta_errors:
        result = (
            None,
            {},
            {},
            [f"metaschema error: {err}" for err in meta_errors],
        )
        schema_cache[resolved] = result
        return result

    result = (schema, {}, {}, [])
    schema_cache[resolved] = result
    return result


def _process_batch_line(
    raw_line: str,
    schema_cache: dict[Path, _CachedSchemaEntry],
) -> dict[str, Any]:
    """Process one NDJSON batch validation request without raising."""
    try:
        req = loads_json_strict(raw_line)
    except (SchemaError, json.JSONDecodeError) as exc:
        return {"ok": False, "errors": [f"request parse error: {exc}"]}

    if not isinstance(req, dict):
        return {
            "ok": False,
            "errors": ["request error: batch request must be a JSON object"],
        }

    schema_raw = req.get("schema")
    if not isinstance(schema_raw, str) or not schema_raw:
        return {
            "ok": False,
            "errors": ["request error: 'schema' must be a non-empty string path"],
        }

    has_instance_path = "instance_path" in req
    has_instance = "instance" in req
    if has_instance_path == has_instance:
        return {
            "ok": False,
            "errors": [
                "request error: specify exactly one of 'instance_path' or 'instance'"
            ],
        }

    schema, ref_cache, pattern_cache, schema_errors = _load_cached_schema(
        schema_raw, schema_cache
    )
    if schema_errors:
        return {"ok": False, "errors": schema_errors}

    if has_instance_path:
        instance_path_raw = req["instance_path"]
        if not isinstance(instance_path_raw, str) or not instance_path_raw:
            return {
                "ok": False,
                "errors": [
                    "request error: 'instance_path' must be a non-empty string path"
                ],
            }
        try:
            instance = load_json_strict(Path(instance_path_raw))
        except (OSError, SchemaError, json.JSONDecodeError) as exc:
            return {
                "ok": False,
                "errors": [f"instance load error ({instance_path_raw}): {exc}"],
            }
    else:
        instance = req["instance"]

    try:
        errors = _validate_instance(
            instance,
            schema,
            schema,
            "$",
            ref_cache,
            pattern_cache,
            check_keywords=False,
        )
    except SchemaError as exc:
        return {"ok": False, "errors": [f"validation error: {exc}"]}

    if errors:
        return {
            "ok": False,
            "errors": [f"validation error: {err}" for err in errors],
        }
    return {"ok": True, "errors": []}


def run_batch(stream_in: Iterable[str], stream_out: TextIO) -> int:
    """Validate newline-delimited JSON requests from `stream_in` to `stream_out`."""
    schema_cache: dict[Path, _CachedSchemaEntry] = {}
    for raw_line in stream_in:
        if not raw_line.strip():
            continue
        response = _process_batch_line(raw_line, schema_cache)
        stream_out.write(json.dumps(response, separators=(",", ":")) + "\n")
        stream_out.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else argv
    if raw_argv == ["--batch"]:
        if hasattr(sys.stdin, "reconfigure"):
            sys.stdin.reconfigure(encoding="utf-8")
        return run_batch(sys.stdin, sys.stdout)

    import argparse  # noqa: PLC0415

    parser = argparse.ArgumentParser(
        description="Validate a JSON document against a Draft 2020-12 JSON Schema offline."
    )
    parser.add_argument(
        "--batch",
        action="store_true",
        help="Read newline-delimited JSON validation requests from stdin and emit JSON results on stdout.",
    )
    parser.add_argument(
        "--schema",
        default=None,
        type=Path,
        help="Path to the Draft 2020-12 JSON Schema file.",
    )
    parser.add_argument(
        "instance",
        nargs="?",
        default=None,
        type=Path,
        help="Path to the JSON instance file to validate.",
    )
    args = parser.parse_args(argv)

    if args.batch:
        if args.schema is not None or args.instance is not None:
            parser.error("--batch cannot be combined with --schema or instance")
        if hasattr(sys.stdin, "reconfigure"):
            sys.stdin.reconfigure(encoding="utf-8")
        return run_batch(sys.stdin, sys.stdout)

    if args.schema is None or args.instance is None:
        parser.error("--schema and instance are required unless --batch is set")

    try:
        schema = load_json_strict(args.schema)
    except (OSError, SchemaError, json.JSONDecodeError) as exc:
        print(f"schema load error ({args.schema}): {exc}", file=sys.stderr)
        return 1

    meta_errors = validate_metaschema(schema, source=str(args.schema))
    if meta_errors:
        for err in meta_errors:
            print(f"metaschema error: {err}", file=sys.stderr)
        return 1

    try:
        instance = load_json_strict(args.instance)
    except (OSError, SchemaError, json.JSONDecodeError) as exc:
        print(f"instance load error ({args.instance}): {exc}", file=sys.stderr)
        return 1

    errors = _validate_instance(
        instance,
        schema,
        schema,
        "$",
        {},
        {},
        check_keywords=False,
    )
    if errors:
        for err in errors:
            print(f"validation error: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
