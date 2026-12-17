"""Fast tests of auth_proxy.py in-process against a stub Mealie; no containers needed."""

import json
import socket
import sys
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import auth_proxy  # noqa: E402

OWNER_HTML = {"Accept": "text/html", auth_proxy.OWNER_HEADER_NAME: "true"}


class _StubMealie(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        pass

    def _reply(self, body: bytes, content_type: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._reply(json.dumps({"access_token": "stub-token"}).encode(), "application/json")

    def do_GET(self) -> None:  # noqa: N802
        self._reply(b"<html>logged-out spa</html>", "text/html")


def _serve(server: auth_proxy.IPv4ThreadingServer) -> None:
    threading.Thread(target=server.serve_forever, daemon=True).start()


@pytest.fixture
def proxy(tmp_path: Path) -> Iterator[tuple[str, Path]]:
    upstream = auth_proxy.IPv4ThreadingServer(("127.0.0.1", 0), _StubMealie)
    _serve(upstream)
    cred_file = tmp_path / "admin-credentials.txt"
    auth_proxy.AuthProxyHandler.upstream_host = "127.0.0.1"
    auth_proxy.AuthProxyHandler.upstream_port = upstream.server_address[1]
    auth_proxy.AuthProxyHandler.cred_file = str(cred_file)
    server = auth_proxy.IPv4ThreadingServer(("127.0.0.1", 0), auth_proxy.AuthProxyHandler)
    _serve(server)
    yield f"http://127.0.0.1:{server.server_address[1]}", cred_file
    server.shutdown()
    upstream.shutdown()


def _write_creds(path: Path) -> None:
    path.write_text("MEALIE_USERNAME=owner@example.test\nMEALIE_PASSWORD=secret\n")


def test_owner_navigation_waits_for_bootstrap_credentials(proxy: tuple[str, Path]) -> None:
    # First boot: the owner's browser loads the SPA a moment before bootstrap persists the credentials.
    url, cred_file = proxy
    threading.Timer(1.0, _write_creds, args=(cred_file,)).start()
    response = requests.get(f"{url}/", headers=OWNER_HTML, allow_redirects=False, timeout=30)
    assert response.status_code == 302, response.text
    assert "mealie.access_token=stub-token" in response.headers["Set-Cookie"]


@pytest.mark.parametrize("path", ["/g/home", "/explore/groups/home"])
def test_owner_is_auto_logged_in_on_public_pages(proxy: tuple[str, Path], path: str) -> None:
    url, cred_file = proxy
    _write_creds(cred_file)
    response = requests.get(f"{url}{path}", headers=OWNER_HTML, allow_redirects=False, timeout=30)
    assert response.status_code == 302, response.text
    assert response.headers["Location"] == path


@pytest.mark.parametrize("path", ["/g/home", "/_nuxt/app.js", "/api/users/self"])
def test_anonymous_and_asset_requests_pass_through(proxy: tuple[str, Path], path: str) -> None:
    url, cred_file = proxy
    _write_creds(cred_file)
    anonymous = requests.get(f"{url}{path}", headers={"Accept": "text/html"}, allow_redirects=False, timeout=30)
    assert anonymous.status_code == 200
    if path != "/g/home":
        owner = requests.get(f"{url}{path}", headers=OWNER_HTML, allow_redirects=False, timeout=30)
        assert owner.status_code == 200


def test_listen_backlog_absorbs_a_burst_of_connections() -> None:
    # A cold SPA load opens ~230 connections at once (every response is Connection: close). With
    # socketserver's default backlog of 5 the kernel dropped the excess SYNs and browsers retried
    # 1s, 3s, 7s later. Don't accept yet, so every connection has to wait in the backlog.
    server = auth_proxy.IPv4ThreadingServer(("127.0.0.1", 0), auth_proxy.AuthProxyHandler)
    sockets: list[socket.socket] = []
    try:
        start = time.monotonic()
        for _ in range(200):
            sockets.append(socket.create_connection(server.server_address, timeout=2))
        assert time.monotonic() - start < 2
    finally:
        for s in sockets:
            s.close()
        server.server_close()
