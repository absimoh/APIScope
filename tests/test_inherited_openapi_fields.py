from apiscope.rules import analyze_spec


def test_path_item_parameters_and_servers_are_checked():
    spec = {
        "openapi": "3.0.3",
        "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}},
        "security": [{"BearerAuth": []}],
        "paths": {
            "/items": {
                "parameters": [{"name": "api_key", "in": "query", "schema": {"type": "string"}}],
                "servers": [{"url": "http://internal.example.test"}],
                "get": {"responses": {"200": {"description": "OK"}}},
            }
        },
    }
    ids = [item.rule_id for item in analyze_spec(spec)]
    assert "API004" in ids
    assert "API005" in ids
    assert "API003" not in ids


def test_undefined_security_scheme_reference_is_reported():
    spec = {
        "openapi": "3.0.3",
        "security": [{"MissingAuth": []}],
        "paths": {"/private": {"get": {"responses": {"200": {"description": "OK"}}}}},
    }
    assert "API006" in {item.rule_id for item in analyze_spec(spec)}
