from apiscope.rules import analyze_spec


def test_detects_missing_authentication_and_http_server():
    spec = {
        "openapi": "3.0.3",
        "servers": [{"url": "http://api.example.test"}],
        "paths": {
            "/account": {
                "get": {
                    "parameters": [
                        {"name": "api_key", "in": "query", "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    ids = {finding.rule_id for finding in analyze_spec(spec)}
    assert {"API001", "API002", "API003", "API004", "API005"} <= ids


def test_global_security_is_inherited_by_operation():
    spec = {
        "openapi": "3.0.3",
        "security": [{"BearerAuth": []}],
        "components": {
            "securitySchemes": {
                "BearerAuth": {"type": "http", "scheme": "bearer"}
            }
        },
        "paths": {
            "/private": {
                "get": {"responses": {"200": {"description": "OK"}}}
            }
        },
    }
    ids = {finding.rule_id for finding in analyze_spec(spec)}
    assert "API003" not in ids
    assert "API001" not in ids
    assert "API002" not in ids


def test_reports_clean_document_as_info():
    spec = {
        "openapi": "3.0.3",
        "security": [{"BearerAuth": []}],
        "components": {
            "securitySchemes": {
                "BearerAuth": {"type": "http", "scheme": "bearer"}
            }
        },
        "paths": {
            "/private": {
                "get": {"responses": {"200": {"description": "OK"}}}
            }
        },
    }
    findings = analyze_spec(spec)
    assert len(findings) == 1
    assert findings[0].rule_id == "API000"
