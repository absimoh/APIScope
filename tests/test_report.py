from apiscope.models import Finding
from apiscope.report import to_html, to_json, to_text


def sample():
    return [
        Finding(
            "API003",
            "Missing security requirement",
            "HIGH",
            "GET /profile",
            "No security requirement declared.",
            "Confirm whether the operation should be protected.",
        )
    ]


def test_json_report_has_finding():
    assert '"API003"' in to_json("sample.json", sample())


def test_text_report_has_location():
    assert "GET /profile" in to_text("sample.json", sample())


def test_html_report_escapes_source():
    report = to_html("<script>alert(1)</script>", sample())
    assert "&lt;script&gt;" in report
    assert "<script>alert(1)</script>" not in report
