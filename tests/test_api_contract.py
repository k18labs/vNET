import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from api_contract import extract_routes, validate_contract


class ExtractRoutesTests(unittest.TestCase):
    def test_extracts_chained_methods_with_nested_handler_calls(self):
        source = '''
        Router::new()
            .route("/v1/networks", get(list_networks).post(apply_network))
            .route(
                "/v1/networks/{name}/endpoints/{endpoint}",
                axum::routing::delete(remove_endpoint),
            )
        '''

        self.assertEqual(
            extract_routes(source),
            {
                "/v1/networks": {"get", "post"},
                "/v1/networks/{name}/endpoints/{endpoint}": {"delete"},
            },
        )

    def test_ignores_route_text_inside_comments_and_strings(self):
        source = r'''
        // .route("/fake-comment", get(fake))
        let example = ".route(\"/fake-string\", get(fake))";
        Router::new().route("/real", get(real))
        '''

        self.assertEqual(extract_routes(source), {"/real": {"get"}})

    def test_does_not_count_method_names_inside_route_literals(self):
        source = r'''
        Router::new().route("/v1/items/post(", get(handler("delete(")))
        '''

        self.assertEqual(extract_routes(source), {"/v1/items/post(": {"get"}})


class ValidateContractTests(unittest.TestCase):
    def contract(self):
        storage_schema = {
            "type": "object",
            "required": ["error"],
            "properties": {
                "error": {
                    "type": "object",
                    "required": ["code", "message"],
                    "properties": {"code": {"const": "storage_exhausted"}, "message": {"type": "string"}},
                }
            },
        }
        content = {"application/json": {"schema": {"$ref": "#/components/schemas/StorageExhausted"}}}
        admin_507 = {"$ref": "#/components/responses/AdminStorageExhausted"}
        agent_507 = {"$ref": "#/components/responses/AgentStorageExhausted"}
        return {
            "openapi": "3.1.0",
            "components": {
                "securitySchemes": {
                    "bearerAuth": {"type": "http", "scheme": "bearer"},
                    "agentMtls": {"type": "mutualTLS"},
                },
                "schemas": {"StorageExhausted": storage_schema},
                "responses": {
                    "AdminStorageExhausted": {
                        "description": "storage exhausted", "content": content,
                        "headers": {"X-Request-ID": {"schema": {"type": "string"}}},
                    },
                    "AgentStorageExhausted": {"description": "storage exhausted", "content": content},
                },
            },
            "paths": {
                "/healthz": {
                    "get": {
                        "operationId": "health",
                        "security": [],
                        "parameters": [
                            {"name": "X-Request-ID", "in": "header", "required": False}
                        ],
                        "responses": {
                            "200": {
                                "description": "ok",
                                "headers": {"X-Request-ID": {"schema": {"type": "string"}}},
                            }
                        },
                    }
                },
                "/v1/networks/{name}": {
                    "get": {
                        "operationId": "getNetwork",
                        "security": [{"bearerAuth": []}],
                        "x-vnet-required-scope": "read",
                        "parameters": [
                            {"name": "name", "in": "path", "required": True},
                            {"name": "X-Request-ID", "in": "header", "required": False},
                        ],
                        "responses": {
                            "200": {
                                "description": "ok",
                                "headers": {"X-Request-ID": {"schema": {"type": "string"}}},
                            },
                            "507": admin_507,
                        },
                    },
                    "post": {
                        "operationId": "updateNetwork",
                        "security": [{"bearerAuth": []}],
                        "x-vnet-required-scope": "network_write",
                        "parameters": [
                            {"name": "name", "in": "path", "required": True},
                            {"name": "X-Request-ID", "in": "header", "required": False},
                            {"name": "Idempotency-Key", "in": "header", "required": False},
                        ],
                        "responses": {
                            "202": {
                                "description": "accepted",
                                "headers": {"X-Request-ID": {"schema": {"type": "string"}}},
                            },
                            "507": admin_507,
                        },
                    },
                },
                "/v1/agent/pull": {
                    "post": {
                        "operationId": "pullAgentAuthority",
                        "security": [{"agentMtls": []}],
                        "responses": {"200": {"description": "ok"}, "507": agent_507},
                    }
                },
            },
        }

    def sources(self):
        return {
            "admin": '''
                Router::new()
                    .route("/healthz", get(health))
                    .route("/v1/networks/{name}", get(network).post(update_network))
            ''',
            "agent": '''
                Router::new().route("/v1/agent/pull", post(pull))
            ''',
        }

    def test_accepts_matching_routes_and_security_classes(self):
        self.assertEqual(validate_contract(self.contract(), self.sources()), [])

    def test_requires_507_on_database_routes(self):
        for path, method in [("/v1/networks/{name}", "post"), ("/v1/agent/pull", "post")]:
            with self.subTest(path=path):
                contract = self.contract()
                del contract["paths"][path][method]["responses"]["507"]
                errors = validate_contract(contract, self.sources())
                self.assertTrue(any(path in error and "507" in error for error in errors))

    def test_requires_stable_storage_exhausted_code(self):
        contract = self.contract()
        error = contract["components"]["schemas"]["StorageExhausted"]["properties"]["error"]
        error["properties"]["code"] = {"type": "string"}
        errors = validate_contract(contract, self.sources())
        self.assertTrue(any("storage_exhausted" in error for error in errors))

    def test_reports_missing_routes_and_methods(self):
        contract = self.contract()
        contract["paths"].pop("/v1/networks/{name}")
        contract["paths"]["/v1/agent/pull"].pop("post")

        errors = validate_contract(contract, self.sources())

        self.assertTrue(any("/v1/networks/{name}" in error for error in errors))
        self.assertTrue(any("/v1/agent/pull" in error for error in errors))

    def test_rejects_undeclared_path_parameters_and_wrong_security(self):
        contract = self.contract()
        operation = contract["paths"]["/v1/networks/{name}"]["get"]
        operation["parameters"] = []
        operation["security"] = []

        errors = validate_contract(contract, self.sources())

        self.assertTrue(any("path parameter" in error for error in errors))
        self.assertTrue(any("security" in error for error in errors))

    def test_requires_request_id_and_idempotency_headers(self):
        contract = self.contract()
        contract["paths"]["/healthz"]["get"]["parameters"] = []
        contract["paths"]["/v1/networks/{name}"]["post"]["parameters"].pop()

        errors = validate_contract(contract, self.sources())

        self.assertTrue(any("X-Request-ID" in error for error in errors))
        self.assertTrue(any("Idempotency-Key" in error for error in errors))

    def test_rejects_request_id_response_header_on_agent_routes_case_insensitively(self):
        contract = self.contract()
        contract["paths"]["/v1/agent/pull"]["post"]["responses"]["200"][
            "headers"
        ] = {"X-Request-Id": {"schema": {"type": "string"}}}

        errors = validate_contract(contract, self.sources())

        self.assertTrue(any("must not claim X-Request-ID" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
