"""Tests for the OOB callback server (blind/stored XSS detection)."""
from __future__ import annotations

import json
import urllib.request

import pytest

from live.callback import CallbackServer

PORT = 19876  # high port unlikely to collide


@pytest.fixture()
def server():
    srv = CallbackServer(host="127.0.0.1", port=PORT)
    srv.start()
    yield srv
    srv.stop()


class TestLifecycle:
    def test_start_stop(self):
        srv = CallbackServer(host="127.0.0.1", port=PORT + 1)
        srv.start()
        # health check
        resp = urllib.request.urlopen(f"http://127.0.0.1:{PORT + 1}/health")
        assert resp.status == 200
        srv.stop()

    def test_callback_url(self, server: CallbackServer):
        assert server.callback_url == f"http://127.0.0.1:{PORT}"


class TestProbeRegistration:
    def test_register_returns_unique_ids(self, server: CallbackServer):
        id1 = server.register_probe("https://a.com", "q", "INJ-1")
        id2 = server.register_probe("https://b.com", "q", "INJ-2")
        assert id1 != id2
        assert len(id1) == 16  # hex(8)

    def test_register_stores_metadata(self, server: CallbackServer):
        pid = server.register_probe("https://target.com/x", "bio", "INJ-5", note="test")
        assert pid in server._probes
        assert server._probes[pid].target_url == "https://target.com/x"
        assert server._probes[pid].injection_id == "INJ-5"


class TestPayloadGeneration:
    def test_img_style(self, server: CallbackServer):
        pid = server.register_probe("https://t.com", "q", "I1")
        p = server.payload(pid, style="img")
        assert "<img src=x onerror=" in p
        assert f"/c/{pid}" in p
        assert "encodeURIComponent" in p

    def test_fetch_style(self, server: CallbackServer):
        pid = server.register_probe("https://t.com", "q", "I2")
        p = server.payload(pid, style="fetch")
        assert "fetch(" in p
        assert f"/c/{pid}" in p

    def test_script_style(self, server: CallbackServer):
        pid = server.register_probe("https://t.com", "q", "I3")
        p = server.payload(pid, style="script")
        assert "<script>" in p
        assert f"/c/{pid}" in p

    def test_unknown_style_raises(self, server: CallbackServer):
        pid = server.register_probe("https://t.com", "q", "I4")
        with pytest.raises(ValueError):
            server.payload(pid, style="unknown")


class TestCallbackHits:
    def test_callback_hit(self, server: CallbackServer):
        pid = server.register_probe("https://t.com/page", "name", "INJ-10")
        url = f"http://127.0.0.1:{PORT}/c/{pid}"
        resp = urllib.request.urlopen(url)
        assert resp.status == 200
        assert resp.headers["Content-Type"] == "image/gif"

        hits = server.get_hits(probe_id=pid)
        assert len(hits) == 1
        assert hits[0]["probe_id"] == pid
        assert hits[0]["injection_id"] == "INJ-10"
        assert hits[0]["target_url"] == "https://t.com/page"

    def test_callback_records_origin(self, server: CallbackServer):
        pid = server.register_probe("https://t.com", "q", "INJ-11")
        url = f"http://127.0.0.1:{PORT}/c/{pid}?o=https%3A%2F%2Fadmin.example.com%2Fusers"
        urllib.request.urlopen(url)

        hits = server.get_hits(probe_id=pid)
        assert hits[0]["origin"] == "https://admin.example.com/users"

    def test_has_callback(self, server: CallbackServer):
        pid = server.register_probe("https://t.com", "q", "INJ-20")
        assert not server.has_callback("INJ-20")

        urllib.request.urlopen(f"http://127.0.0.1:{PORT}/c/{pid}")
        assert server.has_callback("INJ-20")

    def test_get_hits_by_injection_id(self, server: CallbackServer):
        pid1 = server.register_probe("https://t.com", "q", "INJ-30")
        pid2 = server.register_probe("https://t.com", "q", "INJ-31")
        urllib.request.urlopen(f"http://127.0.0.1:{PORT}/c/{pid1}")
        urllib.request.urlopen(f"http://127.0.0.1:{PORT}/c/{pid2}")

        h30 = server.get_hits(injection_id="INJ-30")
        h31 = server.get_hits(injection_id="INJ-31")
        assert len(h30) == 1
        assert len(h31) == 1
        assert h30[0]["probe_id"] == pid1

    def test_multiple_probes_only_hit_one(self, server: CallbackServer):
        pid1 = server.register_probe("https://a.com", "q", "INJ-40")
        server.register_probe("https://b.com", "q", "INJ-41")
        # Only hit pid1
        urllib.request.urlopen(f"http://127.0.0.1:{PORT}/c/{pid1}")

        assert server.has_callback("INJ-40")
        assert not server.has_callback("INJ-41")

    def test_unknown_probe_still_recorded(self, server: CallbackServer):
        urllib.request.urlopen(f"http://127.0.0.1:{PORT}/c/nonexistent123")
        all_hits = server.get_hits()
        assert len(all_hits) == 1
        assert all_hits[0]["probe_id"] == "nonexistent123"
        assert all_hits[0]["injection_id"] == ""


class TestHealthAndStatus:
    def test_health(self, server: CallbackServer):
        resp = urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health")
        assert resp.status == 200
        assert resp.read() == b"ok"

    def test_status(self, server: CallbackServer):
        pid = server.register_probe("https://t.com", "q", "INJ-50")
        urllib.request.urlopen(f"http://127.0.0.1:{PORT}/c/{pid}")

        resp = urllib.request.urlopen(f"http://127.0.0.1:{PORT}/status")
        data = json.loads(resp.read())
        assert data["probes"] == 1
        assert len(data["hits"]) == 1

    def test_404_on_unknown_route(self, server: CallbackServer):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{PORT}/unknown")
            assert False, "should have raised"
        except urllib.error.HTTPError as e:
            assert e.code == 404
