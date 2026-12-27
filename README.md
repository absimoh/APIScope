# APIScope

**A local-first OpenAPI security posture review CLI built with Python.**

APIScope statically reviews a local OpenAPI 3.x JSON document for selected API security design concerns and generates a readable report.

> Use this tool with API specifications you own or are authorized to review. APIScope reads a local file only; it does not connect to or test a live API.

## Features

- Detects missing security scheme definitions.
- Reviews global and per-operation security requirements.
- Flags credential-like query parameter names.
- Flags server URLs that use plain HTTP.
- Text, JSON, and standalone HTML reports.
- Unit tests for parsing, rules, and report output.

## Requirements

- Python 3.10+
- pip

## Install (Windows PowerShell)

    py -3 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install --upgrade pip
    pip install -e ".[dev]"

## Usage

Analyze the included sample:

    apiscope examples/sample-openapi.json

Generate JSON:

    apiscope examples/sample-openapi.json --format json

Save an HTML report:

    apiscope examples/sample-openapi.json --format html --output reports/apiscope.html

Run tests:

    pytest -q

## Rules

| Rule | Meaning | Default severity |
|---|---|---|
| API001 | No security schemes defined | HIGH |
| API002 | No global security requirement | MEDIUM |
| API003 | Operation has no declared security requirement | HIGH |
| API004 | Sensitive-looking query parameter | MEDIUM |
| API005 | Server URL uses plain HTTP | HIGH |
| API000 | No issues detected by enabled rules | INFO |

These are review signals, not proof of exploitable vulnerabilities. Public endpoints may intentionally omit authentication; reviewers must confirm intended behavior.

## Scope and limitations

APIScope parses a local OpenAPI 3.x JSON file. It makes no network requests, does not crawl endpoints, does not send payloads, and does not attempt authentication or exploitation. It does not prove that the implementation matches its specification.

## Project structure

    APIScope/
    ├── apiscope/
    │   ├── __init__.py
    │   ├── cli.py
    │   ├── models.py
    │   ├── parser.py
    │   ├── report.py
    │   └── rules.py
    ├── examples/
    │   └── sample-openapi.json
    ├── tests/
    │   ├── test_parser.py
    │   ├── test_report.py
    │   └── test_rules.py
    ├── .gitignore
    ├── LICENSE
    └── pyproject.toml

## Disclaimer

APIScope is an educational defensive review utility. Findings require manual validation and are not a substitute for a professional security assessment.
