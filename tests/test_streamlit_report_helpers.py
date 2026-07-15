"""Unit tests for streamlit/app.py's _load_attack_surface_report_data() and
_build_final_report_html() — extracted from render_final_report() (previously one
~250-line function mixing file I/O and HTML templating) as a low-risk, mechanical
split: pure data loading and pure string templating, neither touching
Streamlit/session_state, so both are testable without a running Streamlit app."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

APP_PATH = Path(__file__).resolve().parent.parent / "streamlit" / "app.py"


@pytest.fixture(scope="module")
def app_module():
    """Import streamlit/app.py directly. It has module-level Streamlit calls
    (init_session_state(), st.set_page_config, etc.) that require a real
    Streamlit script context to run without error — so this fixture is skipped
    if streamlit isn't importable/runnable standalone in this environment."""
    streamlit = pytest.importorskip("streamlit")
    sys.path.insert(0, str(APP_PATH.parent))
    try:
        spec = importlib.util.spec_from_file_location("streamlit_app", APP_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    except Exception as e:
        pytest.skip(f"streamlit/app.py requires a live Streamlit script context: {e}")
    finally:
        sys.path.remove(str(APP_PATH.parent))
    return module


def test_load_attack_surface_report_data_missing_file(app_module):
    # _load_attack_surface_report_data() resolves Output/<domain>/ relative to
    # streamlit/app.py's own __file__, not cwd — use a domain guaranteed not to
    # have a real Output/ dir rather than trying to fake the path via chdir.
    json_display, total_keys, total_items, file_found = app_module._load_attack_surface_report_data(
        "no-such-host.invalid"
    )
    assert file_found is False
    assert total_keys == 0
    assert "not found" in json_display


def test_load_attack_surface_report_data_valid_json(app_module, tmp_path, monkeypatch):
    # Same __file__-relative resolution constraint — point base_path's Output/
    # dir at a fixture by monkeypatching Path.__file__ resolution isn't practical,
    # so instead monkeypatch the module's own Path symbol usage indirectly via a
    # real Output/<domain>/attack_surface.json under a throwaway domain name.
    real_output_dir = APP_PATH.parent.parent / "Output" / "_test_fixture_domain"
    real_output_dir.mkdir(parents=True, exist_ok=True)
    fixture_file = real_output_dir / "attack_surface.json"
    fixture_file.write_text(json.dumps({"forms": [1, 2], "cookies": [1]}))
    try:
        json_display, total_keys, total_items, file_found = app_module._load_attack_surface_report_data(
            "_test_fixture_domain"
        )
        assert file_found is True
        assert total_keys == 2
        assert total_items == 3
    finally:
        fixture_file.unlink()
        real_output_dir.rmdir()


def test_build_final_report_html_file_found(app_module):
    html_code = app_module._build_final_report_html(
        "testfire.net", json_display="{}", total_keys=2, total_items=3, file_found=True,
    )
    assert "testfire.net" in html_code
    assert "Total Keys" in html_code
    assert "<html>" in html_code


def test_build_final_report_html_not_found(app_module):
    html_code = app_module._build_final_report_html(
        "testfire.net", json_display="not found", total_keys=0, total_items=0, file_found=False,
    )
    assert "not found" in html_code
    assert "Total Keys" not in html_code
