"""Unit tests for config/loader.py::load_targets()'s 3 supported input shapes —
previously only verified by hand."""
import json

from config.loader import load_targets


def test_load_targets_bare_list(tmp_path):
    path = tmp_path / "targets.json"
    path.write_text(json.dumps([{"url": "http://a.com"}, {"url": "http://b.com"}]))

    result = load_targets(path)
    assert len(result.targets) == 2
    assert result.targets[0]["url"] == "http://a.com"


def test_load_targets_dict_with_targets_key(tmp_path):
    path = tmp_path / "targets.json"
    path.write_text(json.dumps({"targets": [{"url": "http://a.com"}], "surface_type": "forms"}))

    result = load_targets(path)
    assert len(result.targets) == 1
    assert result.surface_type == "forms"


def test_load_targets_dict_with_filename_stem_key(tmp_path):
    # attack_surface/_storage.py writes per-category files like forms.json whose
    # top-level key matches the filename stem, not "targets" — main.py's Output/
    # <host>/attack_surface/forms.json is exactly this shape.
    path = tmp_path / "forms.json"
    path.write_text(json.dumps({"forms": [{"source_url": "http://a.com/login.jsp"}]}))

    result = load_targets(path)
    assert len(result.targets) == 1
    assert result.targets[0]["source_url"] == "http://a.com/login.jsp"


def test_load_targets_dict_fallback_to_first_list_value(tmp_path):
    path = tmp_path / "mismatched.json"
    path.write_text(json.dumps({"unrelated_key": [{"url": "http://a.com"}]}))

    result = load_targets(path)
    assert len(result.targets) == 1


def test_load_targets_defaults_when_no_targets_found(tmp_path):
    path = tmp_path / "empty.json"
    path.write_text(json.dumps({"some_scalar": "value"}))

    result = load_targets(path)
    assert result.targets == []
