"""Unit tests for attack_surface/_helpers.py's pure URL/scope helper functions."""
from attack_surface._helpers import SurfaceTracker, _in_scope, _full_url, _url_type


def test_in_scope_true_for_matching_host():
    assert _in_scope("http://example.com/path", "http://example.com")


def test_in_scope_false_for_different_host():
    assert not _in_scope("http://evil.com/path", "http://example.com")


def test_full_url_passthrough_when_absolute():
    assert _full_url("http://example.com/x", "", "http://example.com") == "http://example.com/x"


def test_full_url_builds_from_target_when_relative():
    assert _full_url("/path", "", "http://example.com") == "http://example.com/path"


def test_full_url_uses_host_header_when_present():
    result = _full_url("/path", "Host: other.com\r\n", "http://example.com")
    assert result == "http://other.com/path"


def test_url_type_classification():
    assert _url_type("http://example.com/app.js") == "javascript"
    assert _url_type("http://example.com/style.css") == "stylesheet"
    assert _url_type("http://example.com/logo.png") == "image"
    assert _url_type("http://example.com/page.html") == "page"


def test_surface_tracker_deduplicates():
    tracker = SurfaceTracker()
    assert tracker.is_duplicate("a") is False
    assert tracker.is_duplicate("a") is True
    assert tracker.duplicates_count == 1
