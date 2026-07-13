"""Unit tests for zap/tagger.py's pure URL-correlation logic."""
from zap.tagger import clean_url, normalize_url, get_base_url, match_urls, detect_surface_categories


def test_clean_url_strips_fragment():
    assert clean_url("http://example.com/path?q=1#frag") == "http://example.com/path?q=1"


def test_clean_url_empty():
    assert clean_url("") == ""
    assert clean_url(None) == ""


def test_normalize_url_strips_trailing_slash_and_unquotes():
    assert normalize_url("http://example.com/path%20/") == "http://example.com/path "


def test_get_base_url_strips_query_and_fragment():
    assert get_base_url("http://example.com/path?x=1#y") == "http://example.com/path"


def test_get_base_url_empty():
    assert get_base_url("") == ""


def test_match_urls_true_when_same_base():
    assert match_urls(
        "http://example.com/login?user=<script>",
        "http://example.com/login",
    )


def test_match_urls_false_when_different_path():
    assert not match_urls(
        "http://example.com/login",
        "http://example.com/search",
    )


def test_detect_surface_categories_finds_url_and_method_fields():
    surfaces = {
        "forms": [
            {"action_full": "http://example.com/submit", "method": "POST", "params": ["a"]},
        ],
        "empty": [],
        "not_a_list": "ignored",
    }
    categories = detect_surface_categories(surfaces)
    assert ("forms", "action_full", "method") in categories
    assert all(cat[0] != "empty" for cat in categories)
    assert all(cat[0] != "not_a_list" for cat in categories)
