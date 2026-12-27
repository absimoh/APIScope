"""Static security posture rules for OpenAPI 3.x documents."""

from typing import Any

from .models import Finding

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}
CREDENTIAL_PARAMETER_NAMES = {"token", "access_token", "api_key", "apikey", "password", "secret"}


def _has_security(operation: dict[str, Any], path_item: dict[str, Any], root: dict[str, Any]) -> bool:
    if "security" in operation:
        security = operation["security"]
    elif "security" in path_item:
        security = path_item["security"]
    else:
        security = root.get("security")
    return isinstance(security, list) and len(security) > 0


def _security_schemes(root: dict[str, Any]) -> dict[str, Any]:
    components = root.get("components", {})
    if not isinstance(components, dict):
        return {}
    schemes = components.get("securitySchemes", {})
    return schemes if isinstance(schemes, dict) else {}


def _parameters(operation: dict[str, Any], path_item: dict[str, Any]) -> list[Any]:
    inherited = path_item.get("parameters", [])
    local = operation.get("parameters", [])
    combined = []
    if isinstance(inherited, list):
        combined.extend(inherited)
    if isinstance(local, list):
        combined.extend(local)
    return combined


def _servers(spec: dict[str, Any], path_item: dict[str, Any], operation: dict[str, Any]) -> list[Any]:
    for owner in (operation, path_item, spec):
        if "servers" in owner:
            value = owner["servers"]
            return value if isinstance(value, list) else []
    return []


def analyze_spec(spec: dict[str, Any]) -> list[Finding]:
    """Analyze a parsed OpenAPI document; performs no network requests."""
    findings: list[Finding] = []
    schemes = _security_schemes(spec)
    paths = spec.get("paths", {})

    if not schemes:
        findings.append(Finding(
            "API001", "No security schemes defined", "HIGH",
            "components.securitySchemes",
            "The specification does not define any reusable authentication schemes.",
            "Document the authentication mechanism using an appropriate OpenAPI security scheme.",
        ))

    global_security = spec.get("security")
    if not isinstance(global_security, list) or not global_security:
        findings.append(Finding(
            "API002", "No global security requirement", "MEDIUM",
            "security",
            "The document has no non-empty global security requirement.",
            "If the API requires authentication, define a global security requirement and explicitly mark public operations.",
        ))

    # Report references to undefined schemes so a declared requirement is not mistaken for valid coverage.
    security_locations = [("security", global_security)] if isinstance(global_security, list) else []
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            method_lower = str(method).lower()
            if method_lower not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            location = f"{method_lower.upper()} {path}"
            effective_security = operation.get("security", path_item.get("security", global_security))
            if isinstance(effective_security, list):
                for requirement in effective_security:
                    if not isinstance(requirement, dict):
                        continue
                    for scheme_name in requirement:
                        if scheme_name not in schemes:
                            findings.append(Finding(
                                "API006", "Undefined security scheme reference", "HIGH",
                                f"{location} security",
                                f"Security requirement references undefined scheme '{scheme_name}'.",
                                "Define the referenced scheme under components.securitySchemes or correct the reference.",
                            ))
            if not _has_security(operation, path_item, spec):
                findings.append(Finding(
                    "API003", "Operation has no declared security requirement", "HIGH",
                    location,
                    "This operation does not inherit a non-empty security requirement from the document or path item.",
                    "Confirm whether the operation is intentionally public. Otherwise, declare the required security scheme.",
                ))

            for parameter in _parameters(operation, path_item):
                if not isinstance(parameter, dict):
                    continue
                if parameter.get("in") == "query" and str(parameter.get("name", "")).lower() in CREDENTIAL_PARAMETER_NAMES:
                    findings.append(Finding(
                        "API004", "Sensitive-looking query parameter", "MEDIUM",
                        location,
                        f"Parameter '{parameter.get('name')}' appears to carry a credential in the URL query.",
                        "Avoid placing credentials in URLs; use an appropriate authorization header or request body design.",
                    ))

            for index, server in enumerate(_servers(spec, path_item, operation)):
                if not isinstance(server, dict):
                    continue
                url = server.get("url")
                if isinstance(url, str) and url.lower().startswith("http://"):
                    findings.append(Finding(
                        "API005", "Non-TLS server URL", "HIGH",
                        f"{location} servers[{index}]",
                        f"Server URL uses plain HTTP: {url}",
                        "Use HTTPS for environments that transmit sensitive data.",
                    ))

    if not findings:
        findings.append(Finding(
            "API000", "No issues detected by enabled rules", "INFO",
            "document",
            "The document passed the limited static checks in this version.",
            "Review the API implementation and deployment separately; specification checks cannot prove runtime security.",
        ))
    return findings
