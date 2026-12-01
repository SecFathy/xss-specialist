"""Tests for authenticated scanning support."""
from live.auth import (
    parse_cookie_string, parse_cookie_file, build_auth_config
)
import tempfile, os


def test_parse_cookie_string_simple():
    cookies = parse_cookie_string("session=abc123; user=admin", domain="example.com")
    assert len(cookies) == 2
    assert cookies[0]["name"] == "session"
    assert cookies[0]["value"] == "abc123"
    assert cookies[0]["domain"] == "example.com"


def test_parse_cookie_string_no_domain():
    cookies = parse_cookie_string("token=xyz")
    assert cookies[0]["domain"] == "localhost"


def test_parse_cookie_string_empty():
    assert parse_cookie_string("") == []


def test_parse_cookie_file():
    content = "# Netscape cookie file\n.example.com\tTRUE\t/\tFALSE\t0\tsessid\tabc123\n"
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write(content)
        f.flush()
        cookies = parse_cookie_file(f.name)
    os.unlink(f.name)
    assert len(cookies) == 1
    assert cookies[0]["name"] == "sessid"
    assert cookies[0]["value"] == "abc123"


def test_parse_cookie_file_domain_filter():
    content = ".example.com\tTRUE\t/\tFALSE\t0\ta\t1\n.other.com\tTRUE\t/\tFALSE\t0\tb\t2\n"
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write(content)
        f.flush()
        cookies = parse_cookie_file(f.name, domain_filter="example")
    os.unlink(f.name)
    assert len(cookies) == 1
    assert cookies[0]["name"] == "a"


def test_build_auth_config_bearer():
    cfg = build_auth_config(bearer="mytoken123")
    assert cfg.bearer_token == "mytoken123"
    assert cfg.headers == {}


def test_build_auth_config_header():
    cfg = build_auth_config(header="X-Custom: value1;;X-Other: value2")
    assert cfg.headers["X-Custom"] == "value1"
    assert cfg.headers["X-Other"] == "value2"


def test_build_auth_config_cookies_and_bearer():
    cfg = build_auth_config(cookies="sess=abc", bearer="tok", domain="app.com")
    assert len(cfg.cookies) == 1
    assert cfg.bearer_token == "tok"


def test_apply_to_scope():
    class FakeScope:
        cookies = None
        extra_headers = None
    scope = FakeScope()
    cfg = build_auth_config(cookies="s=1", bearer="tok", domain="x.com")
    cfg.apply_to_scope(scope)
    assert scope.cookies[0]["name"] == "s"
    assert scope.extra_headers["Authorization"] == "Bearer tok"
