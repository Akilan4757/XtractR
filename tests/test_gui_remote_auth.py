import base64

from gui.app import create_app


def test_remote_requests_require_token(monkeypatch, tmp_path):
    monkeypatch.delenv("XTRACTR_GUI_TOKEN", raising=False)
    client = create_app(str(tmp_path)).test_client()
    response = client.get("/api/cases", environ_base={"REMOTE_ADDR": "192.0.2.10"})
    assert response.status_code == 403


def test_remote_requests_accept_configured_basic_token(monkeypatch, tmp_path):
    token = "test-only-token-with-at-least-32-characters"
    monkeypatch.setenv("XTRACTR_GUI_TOKEN", token)
    client = create_app(str(tmp_path)).test_client()
    denied = client.get("/api/cases", environ_base={"REMOTE_ADDR": "192.0.2.10"})
    assert denied.status_code == 401
    accepted = client.get(
        "/api/cases",
        environ_base={"REMOTE_ADDR": "192.0.2.10"},
        headers={"Authorization": "Basic " + base64.b64encode(("xtractr:" + token).encode()).decode()},
    )
    assert accepted.status_code == 200


def test_loopback_remains_local_workstation_compatible(monkeypatch, tmp_path):
    monkeypatch.delenv("XTRACTR_GUI_TOKEN", raising=False)
    client = create_app(str(tmp_path)).test_client()
    assert client.get("/api/cases", environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code == 200


def test_loopback_reverse_proxy_can_require_auth(monkeypatch, tmp_path):
    token = "proxy-token-with-more-than-32-random-characters"
    monkeypatch.setenv("XTRACTR_GUI_TOKEN", token)
    client = create_app(str(tmp_path), require_auth=True).test_client()
    assert client.get("/api/cases", environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code == 401
