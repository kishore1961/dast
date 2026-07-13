"""Unit tests for scan/layout.py, the run-id/filesystem helpers that main_attack.py
and parallel.py depend on (this module did not exist at all before Phase 3)."""
import json

from scan.layout import (
    build_run_id,
    slugify,
    target_folder_from_url,
    update_latest_pointer,
    utc_now_iso,
    write_json_atomic,
)


def test_slugify_basic():
    assert slugify("Hello World!") == "hello-world"


def test_slugify_empty_uses_default():
    assert slugify("") == "default"
    assert slugify(None) == "default"


def test_target_folder_from_url():
    assert target_folder_from_url("https://dast.cf.adapid.link/path") == "dast.cf.adapid.link"


def test_target_folder_from_url_with_port():
    assert target_folder_from_url("http://example.com:8080/x") == "example.com-8080"


def test_target_folder_from_url_no_hostname_uses_default():
    assert target_folder_from_url("not-a-url", default="default") == "default"


def test_build_run_id_contains_mode_and_label():
    run_id = build_run_id("single", "forms")
    assert "single" in run_id
    assert "forms" in run_id


def test_utc_now_iso_is_iso_format():
    ts = utc_now_iso()
    assert "T" in ts
    assert ts.endswith("+00:00") or ts.endswith("Z")


def test_write_json_atomic_and_update_latest_pointer(tmp_path):
    target = tmp_path / "sub" / "file.json"
    write_json_atomic(target, {"a": 1})
    assert json.loads(target.read_text()) == {"a": 1}

    mode_root = tmp_path / "mode"
    update_latest_pointer(mode_root, {"run_id": "abc"})
    assert json.loads((mode_root / "latest.json").read_text()) == {"run_id": "abc"}
