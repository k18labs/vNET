#!/usr/bin/env python3
"""Validate that the OpenAPI document covers the Axum HTTP routers."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

HTTP_METHODS = {
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
    "trace",
    "connect",
}
PATH_PARAMETER = re.compile(r"\{([^{}]+)\}")
METHOD_CALL = re.compile(r"\b(" + "|".join(sorted(HTTP_METHODS)) + r")\s*\(")


def _route_expression(source: str, opening: int) -> str:
    """Return one balanced Rust call's contents, skipping strings/comments."""
    depth = 0
    index = opening
    in_string = False
    escaped = False
    line_comment = False
    block_comment = 0

    while index < len(source):
        char = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""

        if line_comment:
            if char == "\n":
                line_comment = False
        elif block_comment:
            if char == "/" and following == "*":
                block_comment += 1
                index += 1
            elif char == "*" and following == "/":
                block_comment -= 1
                index += 1
        elif in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == "/" and following == "/":
            line_comment = True
            index += 1
        elif char == "/" and following == "*":
            block_comment = 1
            index += 1
        elif char == '"':
            in_string = True
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return source[opening + 1 : index]
        index += 1

    raise ValueError("unterminated Axum .route(...) call")


def _route_call_openings(source: str) -> list[int]:
    """Find route-call parens only in Rust code, not comments or literals."""
    openings: list[int] = []
    index = 0
    line_comment = False
    block_comment = 0
    while index < len(source):
        char = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""

        if line_comment:
            if char == "\n":
                line_comment = False
            index += 1
            continue
        if block_comment:
            if char == "/" and following == "*":
                block_comment += 1
                index += 2
            elif char == "*" and following == "/":
                block_comment -= 1
                index += 2
            else:
                index += 1
            continue
        if char == "/" and following == "/":
            line_comment = True
            index += 2
            continue
        if char == "/" and following == "*":
            block_comment = 1
            index += 2
            continue

        raw_prefix = re.match(r"(?:br|r)(#{0,255})\"", source[index:])
        if raw_prefix:
            terminator = '"' + raw_prefix.group(1)
            end = source.find(terminator, index + len(raw_prefix.group(0)))
            if end < 0:
                raise ValueError("unterminated Rust raw string")
            index = end + len(terminator)
            continue
        if char == '"':
            index += 1
            escaped = False
            while index < len(source):
                current = source[index]
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == '"':
                    index += 1
                    break
                index += 1
            continue

        if source.startswith(".route", index):
            after_name = index + len(".route")
            if after_name == len(source) or not (
                source[after_name].isalnum() or source[after_name] == "_"
            ):
                opening = after_name
                while opening < len(source) and source[opening].isspace():
                    opening += 1
                if opening < len(source) and source[opening] == "(":
                    openings.append(opening)
                    index = opening + 1
                    continue
        index += 1
    return openings


def _without_rust_literals_and_comments(source: str) -> str:
    """Blank strings and comments while preserving method-call syntax."""
    code = list(source)
    index = 0
    while index < len(source):
        end = index
        if source.startswith("//", index):
            end = source.find("\n", index)
            if end < 0:
                end = len(source)
        elif source.startswith("/*", index):
            depth = 1
            end = index + 2
            while end < len(source) and depth:
                if source.startswith("/*", end):
                    depth += 1
                    end += 2
                elif source.startswith("*/", end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
            if depth:
                raise ValueError("unterminated Rust block comment")
        else:
            raw_prefix = re.match(r"(?:br|r)(#{0,255})\"", source[index:])
            if raw_prefix:
                terminator = '"' + raw_prefix.group(1)
                close = source.find(terminator, index + len(raw_prefix.group(0)))
                if close < 0:
                    raise ValueError("unterminated Rust raw string")
                end = close + len(terminator)
            elif source[index] == '"':
                end = index + 1
                escaped = False
                while end < len(source):
                    char = source[end]
                    if escaped:
                        escaped = False
                    elif char == "\\":
                        escaped = True
                    elif char == '"':
                        end += 1
                        break
                    end += 1
                else:
                    raise ValueError("unterminated Rust string")

        if end > index:
            for position in range(index, end):
                if code[position] != "\n":
                    code[position] = " "
            index = end
        else:
            index += 1
    return "".join(code)


def extract_routes(source: str) -> dict[str, set[str]]:
    """Collect the literal path and HTTP methods registered by Axum."""
    routes: dict[str, set[str]] = {}
    for opening in _route_call_openings(source):
        expression = _route_expression(source, opening)
        path_match = re.match(r'\s*"([^"\\]*(?:\\.[^"\\]*)*)"\s*,', expression)
        if not path_match:
            raise ValueError("Axum .route(...) path must be a string literal")
        path = bytes(path_match.group(1), "utf-8").decode("unicode_escape")
        code_expression = _without_rust_literals_and_comments(expression)
        methods = {method.group(1) for method in METHOD_CALL.finditer(code_expression)}
        if not methods:
            raise ValueError(f"Axum route {path!r} has no recognized HTTP method")
        routes.setdefault(path, set()).update(methods)
    return routes


def _expected_scope(path: str, method: str) -> str:
    if path.startswith("/v1/identity/"):
        return "identity_admin"
    if method in {"get", "head"}:
        return "read"
    return "network_write"


def _local_references(value: Any) -> list[str]:
    if isinstance(value, dict):
        current = [value["$ref"]] if isinstance(value.get("$ref"), str) else []
        return current + [
            reference
            for child in value.values()
            for reference in _local_references(child)
        ]
    if isinstance(value, list):
        return [reference for child in value for reference in _local_references(child)]
    return []


def validate_contract(contract: dict[str, Any], sources: dict[str, str]) -> list[str]:
    """Return route, path-parameter, and authentication contract errors."""
    errors: list[str] = []
    if contract.get("openapi") != "3.1.0":
        errors.append("OpenAPI version must be 3.1.0")

    schemes = contract.get("components", {}).get("securitySchemes", {})
    if schemes.get("bearerAuth", {}).get("type") != "http" or schemes.get(
        "bearerAuth", {}
    ).get("scheme") != "bearer":
        errors.append("security scheme bearerAuth must use HTTP bearer authentication")
    if schemes.get("agentMtls", {}).get("type") != "mutualTLS":
        errors.append("security scheme agentMtls must use mutualTLS")
    components = contract.get("components", {})
    for reference in _local_references(contract):
        parts = reference.split("/")
        if (
            len(parts) != 4
            or parts[:2] != ["#", "components"]
            or parts[2] not in {"schemas", "responses"}
            or parts[3] not in components.get(parts[2], {})
        ):
            errors.append(f"unresolved or unsupported local reference: {reference}")

    schema = components.get("schemas", {}).get("StorageExhausted", {})
    detail = schema.get("properties", {}).get("error", {})
    if (
        "error" not in schema.get("required", [])
        or not {"code", "message"}.issubset(detail.get("required", []))
        or detail.get("properties", {}).get("code", {}).get("const") != "storage_exhausted"
    ):
        errors.append("HTTP 507 must require error.code=storage_exhausted and error.message")

    actual: dict[str, set[str]] = {}
    actual_router: dict[str, str] = {}
    for source_name, source in sources.items():
        try:
            routes = extract_routes(source)
        except ValueError as error:
            errors.append(f"could not parse {source_name} router: {error}")
            continue
        for path, methods in routes.items():
            if path in actual:
                errors.append(f"route {path} is registered in more than one router")
            if path.startswith("/v1/agent/") != (source_name == "agent"):
                errors.append(
                    f"agent route {path} must be registered by the mTLS agent router"
                    if path.startswith("/v1/agent/")
                    else f"non-agent route {path} cannot be registered by the mTLS agent router"
                )
            actual[path] = methods
            actual_router[path] = source_name

    documented = contract.get("paths", {})
    for path in sorted(actual.keys() - documented.keys()):
        errors.append(f"route {path} is missing from OpenAPI paths")
    for path in sorted(documented.keys() - actual.keys()):
        errors.append(f"OpenAPI path {path} is not registered by an Axum router")

    operation_ids: set[str] = set()
    for path in sorted(actual.keys() & documented.keys()):
        path_item = documented[path]
        operations = {key for key in path_item if key in HTTP_METHODS}
        for method in sorted(actual[path] - operations):
            errors.append(f"route {method.upper()} {path} is missing from OpenAPI")
        for method in sorted(operations - actual[path]):
            errors.append(f"OpenAPI operation {method.upper()} {path} is not registered")

        expected_parameters = set(PATH_PARAMETER.findall(path))
        for method in sorted(actual[path] & operations):
            operation = path_item[method]
            declared_parameters = {
                parameter.get("name")
                for parameter in operation.get("parameters", [])
                if parameter.get("in") == "path" and parameter.get("required") is True
            }
            if declared_parameters != expected_parameters:
                errors.append(
                    f"{method.upper()} {path} path parameter declarations "
                    f"{sorted(declared_parameters)} do not match {sorted(expected_parameters)}"
                )
            if not operation.get("operationId"):
                errors.append(f"{method.upper()} {path} is missing operationId")
            elif operation["operationId"] in operation_ids:
                errors.append(f"duplicate operationId: {operation['operationId']}")
            else:
                operation_ids.add(operation["operationId"])
            if not operation.get("responses"):
                errors.append(f"{method.upper()} {path} is missing responses")

            router_name = actual_router[path]
            responses = {}
            for status, response in operation.get("responses", {}).items():
                if "$ref" in response:
                    component = response["$ref"].removeprefix("#/components/responses/")
                    response = components.get("responses", {}).get(component, {})
                responses[status] = response
            if path != "/healthz":
                media = responses.get("507", {}).get("content", {}).get("application/json", {})
                if media.get("schema", {}).get("$ref") != "#/components/schemas/StorageExhausted":
                    errors.append(f"{method.upper()} {path} must document HTTP 507 storage_exhausted")

            if router_name == "agent":
                expected_security: list[dict[str, list[str]]] = [{"agentMtls": []}]
                expected_scope = None
            elif path == "/healthz":
                expected_security: list[dict[str, list[str]]] = []
                expected_scope = None
            else:
                expected_security = [{"bearerAuth": []}]
                expected_scope = _expected_scope(path, method)
            if operation.get("security") != expected_security:
                errors.append(
                    f"{method.upper()} {path} has the wrong security requirement; "
                    f"expected {expected_security}"
                )
            headers = {
                parameter.get("name", "").lower()
                for parameter in operation.get("parameters", [])
                if parameter.get("in") == "header"
            }
            if router_name == "agent":
                if any(
                    any(
                        header_name.lower() == "x-request-id"
                        for header_name in response.get("headers", {})
                    )
                    for response in responses.values()
                ):
                    errors.append(
                        f"{method.upper()} {path} must not claim X-Request-ID; "
                        "agent routes bypass the administrator request-ID layer"
                    )
            else:
                if "x-request-id" not in headers:
                    errors.append(
                        f"{method.upper()} {path} must document the optional X-Request-ID header"
                    )
                if any(
                    "X-Request-ID" not in response.get("headers", {})
                    for status, response in responses.items()
                    if status != "default"
                ):
                    errors.append(
                        f"{method.upper()} {path} must document X-Request-ID on every explicit response"
                    )
            if (
                expected_scope
                and method in {"post", "put", "patch", "delete"}
                and "idempotency-key" not in headers
            ):
                errors.append(
                    f"{method.upper()} {path} must document optional Idempotency-Key support"
                )
            if expected_scope and operation.get("x-vnet-required-scope") != expected_scope:
                errors.append(
                    f"{method.upper()} {path} must declare x-vnet-required-scope="
                    f"{expected_scope}"
                )

    return errors


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    spec_path = root / "docs" / "openapi-v1.json"
    try:
        contract = json.loads(spec_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"could not load {spec_path}: {error}")
        return 1

    sources = {
        "admin": (root / "crates" / "api" / "src" / "lib.rs").read_text(
            encoding="utf-8"
        ),
        "agent": (root / "crates" / "api" / "src" / "agent.rs").read_text(
            encoding="utf-8"
        ),
    }
    errors = validate_contract(contract, sources)
    if errors:
        print("API contract validation failed:")
        for error in errors:
            print(f"- {error}")
        return 1
    route_count = sum(
        len({method for method in path_item if method in HTTP_METHODS})
        for path_item in contract["paths"].values()
    )
    print(f"API contract valid: {len(contract['paths'])} paths, {route_count} operations")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
