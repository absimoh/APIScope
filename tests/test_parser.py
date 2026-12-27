import json
import pytest

from apiscope.parser import SpecError, load_spec


def test_load_valid_openapi_json(tmp_path):
    path = tmp_path / "spec.json"
    path.write_text(json.dumps({"openapi": "3.0.3", "paths": {}}), encoding="utf-8")
    assert load_spec(path)["openapi"] == "3.0.3"


def test_reject_non_openapi_document(tmp_path):
    path = tmp_path / "spec.json"
    path.write_text('{"hello":"world"}', encoding="utf-8")
    with pytest.raises(SpecError):
        load_spec(path)


def test_reject_invalid_json(tmp_path):
    path = tmp_path / "spec.json"
    path.write_text("{bad json", encoding="utf-8")
    with pytest.raises(SpecError):
        load_spec(path)
