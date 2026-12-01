"""A small, strict JSON Schema validator (draft 2020-12 subset).

This exists because AgentVault's core must run with no third-party packages.
It implements the keywords used by AgentVault's own schemas and rejects unknown
validation keywords loudly, so a typo in a schema cannot silently weaken
validation.

Supported: type, enum, const, properties, required, additionalProperties,
items, minItems/maxItems, uniqueItems, minLength/maxLength, pattern, format
(date-time, uri, email), minimum/maximum, exclusiveMinimum/exclusiveMaximum,
anyOf, oneOf, allOf, not, $ref (local JSON Pointer), boolean schemas.

Not supported (and rejected): remote $ref, unevaluatedProperties, if/then/else,
patternProperties, dependencies.
"""

from __future__ import annotations

import math
import re
from typing import Any
from urllib.parse import urlparse

from ..errors import ConfigError

_UNSUPPORTED = {
    "unevaluatedProperties",
    "if",
    "then",
    "else",
    "patternProperties",
    "dependencies",
    "dependentSchemas",
    "propertyNames",
    "contains",
    "prefixItems",
}
_ANNOTATIONS = {
    "$schema",
    "$id",
    "$anchor",
    "$comment",
    "title",
    "description",
    "default",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
}
_KNOWN = {
    "$ref",
    "$defs",
    "definitions",
    "type",
    "enum",
    "const",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minLength",
    "maxLength",
    "pattern",
    "format",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "anyOf",
    "oneOf",
    "allOf",
    "not",
    "minProperties",
    "maxProperties",
}

_DATE_TIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$"
)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class SchemaDefinitionError(ConfigError):
    code = "schema_definition_error"


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _matches_type(value: Any, expected: str | list[str]) -> bool:
    if isinstance(expected, list):
        return any(_matches_type(value, item) for item in expected)
    actual = _json_type(value)
    if expected == "number":
        return actual in ("number", "integer")
    return actual == expected


def _resolve_pointer(root: Any, ref: str) -> Any:
    if not ref.startswith("#"):
        raise SchemaDefinitionError(f"remote $ref is not supported: {ref!r}")
    pointer = ref[1:]
    if pointer in ("", "/"):
        return root
    if not pointer.startswith("/"):
        raise SchemaDefinitionError(f"invalid $ref pointer: {ref!r}")
    node = root
    for raw in pointer.lstrip("/").split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and token in node:
            node = node[token]
        elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
            node = node[int(token)]
        else:
            raise SchemaDefinitionError(f"unresolvable $ref: {ref!r}")
    return node


class SchemaValidator:
    def __init__(self, schema: dict[str, Any] | bool) -> None:
        if not isinstance(schema, (dict, bool)):
            raise SchemaDefinitionError("a JSON Schema must be an object or boolean")
        self.root = schema
        self.errors: list[str] = []
        self._check_schema(schema, "$", 0)

    # -- schema self-check -------------------------------------------------
    def _check_schema(self, schema: Any, path: str, depth: int) -> None:
        if depth > 64:
            raise SchemaDefinitionError("schema nesting is too deep")
        if isinstance(schema, bool):
            return
        if not isinstance(schema, dict):
            raise SchemaDefinitionError(f"{path}: schema must be an object or boolean")
        unknown = set(schema) - _KNOWN - _ANNOTATIONS
        if unknown:
            raise SchemaDefinitionError(f"{path}: unsupported schema keywords: {sorted(unknown)}")
        unsupported = set(schema) & _UNSUPPORTED
        if unsupported:
            raise SchemaDefinitionError(
                f"{path}: unsupported schema keywords: {sorted(unsupported)}"
            )
        if "$ref" in schema:
            target = _resolve_pointer(self.root, schema["$ref"])
            if target is schema:
                raise SchemaDefinitionError(f"{path}: circular $ref at {schema['$ref']!r}")
            return
        if "type" in schema:
            allowed = schema["type"]
            types = allowed if isinstance(allowed, list) else [allowed]
            valid = {"object", "array", "string", "number", "integer", "boolean", "null"}
            if not types or any(not isinstance(t, str) or t not in valid for t in types):
                raise SchemaDefinitionError(f"{path}: invalid type declaration")
        if "pattern" in schema:
            try:
                re.compile(schema["pattern"])
            except re.error as exc:
                raise SchemaDefinitionError(f"{path}: invalid pattern: {exc}") from exc
        for key in ("properties", "$defs", "definitions"):
            if key in schema:
                if not isinstance(schema[key], dict):
                    raise SchemaDefinitionError(f"{path}/{key}: must be an object")
                for name, subschema in schema[key].items():
                    if key in ("$defs", "definitions"):
                        self._check_schema(subschema, f"{path}/{key}/{name}", depth + 1)
                    else:
                        self._check_schema(subschema, f"{path}/properties/{name}", depth + 1)
        if "items" in schema:
            items = schema["items"]
            if isinstance(items, list):
                for index, sub in enumerate(items):
                    self._check_schema(sub, f"{path}/items/{index}", depth + 1)
            else:
                self._check_schema(items, f"{path}/items", depth + 1)
        for key in ("additionalProperties", "not"):
            if key in schema:
                self._check_schema(schema[key], f"{path}/{key}", depth + 1)
        for key in ("anyOf", "oneOf", "allOf"):
            if key in schema:
                if not isinstance(schema[key], list) or not schema[key]:
                    raise SchemaDefinitionError(f"{path}/{key}: must be a non-empty array")
                for index, sub in enumerate(schema[key]):
                    self._check_schema(sub, f"{path}/{key}/{index}", depth + 1)
        if "required" in schema and (
            not isinstance(schema["required"], list)
            or any(not isinstance(item, str) for item in schema["required"])
        ):
            raise SchemaDefinitionError(f"{path}/required: must be an array of strings")

    # -- instance validation ----------------------------------------------
    def validate(self, instance: Any, *, root: Any | None = None) -> list[str]:
        self.errors = []
        self._validate(instance, self.root, "$", 0, root if root is not None else self.root)
        return list(self.errors)

    def is_valid(self, instance: Any) -> bool:
        return not self.validate(instance)

    def _fail(self, path: str, message: str) -> None:
        self.errors.append(f"{path}: {message}")

    def _validate(self, value: Any, schema: Any, path: str, depth: int, root: Any) -> None:
        if depth > 64:
            self._fail(path, "instance nesting is too deep")
            return
        if schema is True:
            return
        if schema is False:
            self._fail(path, "value is not allowed here")
            return
        if not isinstance(schema, dict):
            self._fail(path, "invalid schema")
            return
        if "$ref" in schema:
            target = _resolve_pointer(root, schema["$ref"])
            self._validate(value, target, path, depth + 1, root)
            return

        if "type" in schema and not _matches_type(value, schema["type"]):
            expected = schema["type"]
            self._fail(
                path,
                f"expected type {expected!r}, got {_json_type(value)!r}",
            )
            return

        if "const" in schema and value != schema["const"]:
            self._fail(path, f"must equal {schema['const']!r}")
        if "enum" in schema and value not in schema["enum"]:
            self._fail(path, f"must be one of {schema['enum']!r}")

        if isinstance(value, str):
            self._validate_string(value, schema, path)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            self._validate_number(value, schema, path)
        elif isinstance(value, list):
            self._validate_array(value, schema, path, depth, root)
        elif isinstance(value, dict):
            self._validate_object(value, schema, path, depth, root)

        if "allOf" in schema:
            for subschema in schema["allOf"]:
                self._validate(value, subschema, path, depth + 1, root)
        if "anyOf" in schema:
            matches = 0
            for subschema in schema["anyOf"]:
                saved = len(self.errors)
                self._validate(value, subschema, path, depth + 1, root)
                if len(self.errors) == saved:
                    matches += 1
                del self.errors[saved:]
            if matches == 0:
                self._fail(path, "does not match any allowed schema")
        if "oneOf" in schema:
            matches = 0
            for subschema in schema["oneOf"]:
                saved = len(self.errors)
                self._validate(value, subschema, path, depth + 1, root)
                if len(self.errors) == saved:
                    matches += 1
                del self.errors[saved:]
            if matches != 1:
                self._fail(path, f"must match exactly one schema (matched {matches})")
        if "not" in schema:
            saved = len(self.errors)
            self._validate(value, schema["not"], path, depth + 1, root)
            matched = len(self.errors) == saved
            del self.errors[saved:]
            if matched:
                self._fail(path, "matches a forbidden schema")

    def _validate_string(self, value: str, schema: dict[str, Any], path: str) -> None:
        if "minLength" in schema and len(value) < schema["minLength"]:
            self._fail(path, f"must be at least {schema['minLength']} characters")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            self._fail(path, f"must be at most {schema['maxLength']} characters")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            self._fail(path, f"does not match pattern {schema['pattern']!r}")
        fmt = schema.get("format")
        if fmt == "date-time" and not _DATE_TIME_RE.match(value):
            self._fail(path, "must be an RFC 3339 date-time")
        elif fmt == "uri":
            parsed = urlparse(value)
            if not parsed.scheme or " " in value:
                self._fail(path, "must be a URI with a scheme")
        elif fmt == "email" and not _EMAIL_RE.match(value):
            self._fail(path, "must be an email address")

    def _validate_number(self, value: float, schema: dict[str, Any], path: str) -> None:
        if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
            self._fail(path, "must be a finite number")
            return
        if "minimum" in schema and value < schema["minimum"]:
            self._fail(path, f"must be >= {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            self._fail(path, f"must be <= {schema['maximum']}")
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            self._fail(path, f"must be > {schema['exclusiveMinimum']}")
        if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]:
            self._fail(path, f"must be < {schema['exclusiveMaximum']}")

    def _validate_array(
        self, value: list[Any], schema: dict[str, Any], path: str, depth: int, root: Any
    ) -> None:
        if "minItems" in schema and len(value) < schema["minItems"]:
            self._fail(path, f"must have at least {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            self._fail(path, f"must have at most {schema['maxItems']} items")
        if schema.get("uniqueItems"):
            seen: list[Any] = []
            for index, item in enumerate(value):
                if item in seen:
                    self._fail(f"{path}[{index}]", "must be unique")
                seen.append(item)
        items = schema.get("items")
        if isinstance(items, list):
            for index, subschema in enumerate(items):
                if index < len(value):
                    self._validate(value[index], subschema, f"{path}[{index}]", depth + 1, root)
        elif items is not None:
            for index, item in enumerate(value):
                self._validate(item, items, f"{path}[{index}]", depth + 1, root)

    def _validate_object(
        self, value: dict[str, Any], schema: dict[str, Any], path: str, depth: int, root: Any
    ) -> None:
        required = schema.get("required", [])
        for key in required:
            if key not in value:
                self._fail(path, f"missing required property {key!r}")
        if "minProperties" in schema and len(value) < schema["minProperties"]:
            self._fail(path, f"must have at least {schema['minProperties']} properties")
        if "maxProperties" in schema and len(value) > schema["maxProperties"]:
            self._fail(path, f"must have at most {schema['maxProperties']} properties")
        properties = schema.get("properties", {})
        for key, subschema in properties.items():
            if key in value:
                self._validate(value[key], subschema, f"{path}.{key}", depth + 1, root)
        additional = schema.get("additionalProperties", True)
        if additional is not True:
            extras = [key for key in value if key not in properties]
            if additional is False:
                for key in extras:
                    self._fail(path, f"unexpected property {key!r}")
            else:
                for key in extras:
                    self._validate(value[key], additional, f"{path}.{key}", depth + 1, root)


def validate_instance(instance: Any, schema: dict[str, Any] | bool) -> list[str]:
    return SchemaValidator(schema).validate(instance)


def require_valid(instance: Any, schema: dict[str, Any] | bool, *, label: str = "document") -> None:
    from ..errors import ValidationError

    errors = validate_instance(instance, schema)
    if errors:
        preview = "; ".join(errors[:8])
        more = "" if len(errors) <= 8 else f" (and {len(errors) - 8} more)"
        raise ValidationError(f"{label} is invalid: {preview}{more}", details={"errors": errors})
