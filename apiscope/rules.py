"""Static security posture rules for OpenAPI 3.x documents."""

from typing import Any

from .models import Finding

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}


def _has_security(operation: dict[str, Any], root: dict[str, Any]) -> bool:
    if "security" in operation:
        security = operation["security"]
    else:
        security = root.get("security")
    return isinstance(security, list) and len(security) > 0


def _security_schemes(root: dict[str, Any]) -> dict[str, Any]:
    components = root.get("components", {})
    if not isinstance(components, dict):
        return {}
    schemes = components.get("securitySchemes", {})
    return schemes if isinstance(schemes, dict) else {}


def analyze_spec(spec: dict[str, Any]) -> list[Finding]:
    """Analyze a parsed OpenAPI document; performs no network requests."""
    findings: list[Finding] = []
    schemes = _security_schemes(spec)
    paths = spec.get("paths", {})

    if not schemes:
        findings.append(
            Finding(
                "API001",
                "No security schemes defined",
                "HIGH",
                "components.securitySchemes",
                "The specification does not define any reusable authentication schemes.",
                "Document the authentication mechanism using an appropriate OpenAPI security scheme.",
            )
        )

    global_security = spec.get("security")
    if not global_security:
        findings.append(
            Finding(
                "API002",
                "No global security requirement",
                "MEDIUM",
                "security",
                "The document has no non-empty global security requirement.",
                "If the API requires authentication, define a global security requirement and explicitly mark public operations.",
            )
        )

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            method_lower = str(method).lower()
            if method_lower not in HTTP_METHODS or not isinstance(operation, dict):
                continue

            location = f"{method_lower.upper()} {path}"
            if not _has_security(operation, spec):
                findings.append(
                    Finding(
                        "API003",
                        "Operation has no declared security requirement",
                        "HIGH",
                        location,
                        "This operation does not inherit a non-empty security requirement from the document.",
                        "Confirm whether the operation is intentionally public. Otherwise, declare the required security scheme.",
                    )
                )

            parameters = operation.get("parameters", [])
            if isinstance(parameters, list):
                for parameter in parameters:
                    if not isinstance(parameter, dict):
                        continue
                    if parameter.get("in") == "query" and str(parameter.get("name", "")).lower() in {
                        "token", "access_token", "api_key", "apikey", "password", "secret"
                    }:
                        findings.append(
                            Finding(
                                "API004",
                                "Sensitive-looking query parameter",
                                "MEDIUM",
                                location,
                                f"Parameter '{parameter.get('name')}' appears to carry a credential in the URL query.",
                                "Avoid placing credentials in URLs; use an appropriate authorization header or request body design.",
                            )
                        )

    servers = spec.get("servers", [])
    if isinstance(servers, list):
        for index, server in enumerate(servers):
            if not isinstance(server, dict):
                continue
            url = server.get("url")
            if isinstance(url, str) and url.lower().startswith("http://"):
                findings.append(
                    Finding(
                        "API005",
                        "Non-TLS server URL",
                        "HIGH",
                        f"servers[{index}]",
                        f"Server URL uses plain HTTP: {url}",
                        "Use HTTPS for environments that transmit sensitive data.",
                    )
                )

    if not findings:
        findings.append(
            Finding(
                "API000",
                "No issues detected by enabled rules",
                "INFO",
                "document",
                "The document passed the limited static checks in this version.",
                "Review the API implementation and deployment separately; specification checks cannot prove runtime security.",
            )
        )

    return findings
