"""Tests for the fork extensions: secret files, failover URLs and sanitization."""

from unittest.mock import MagicMock, patch

import pytest
import requests

from prometheus_mcp_server import fork_extensions as ext
from prometheus_mcp_server.server import config, make_prometheus_request


@pytest.fixture(autouse=True)
def restore_config():
    saved = (config.url, list(config.fallback_urls), config.sanitizer, config.username, config.password, config.token)
    config.username = config.password = config.token = ""
    yield
    config.url, config.fallback_urls, config.sanitizer, config.username, config.password, config.token = saved


def response(data=None, status=200):
    mock = MagicMock()
    mock.status_code = status
    if status >= 400:
        error = requests.exceptions.HTTPError(f"{status} for url: http://10.1.2.3:9090/api/v1/query")
        error.response = mock
        mock.raise_for_status.side_effect = error
    mock.json.return_value = {"status": "success", "data": data or {"resultType": "vector", "result": []}}
    return mock


def test_env_or_file_prefers_value_then_file(tmp_path, monkeypatch):
    secret = tmp_path / "password"
    secret.write_text("from-file\n")
    monkeypatch.setenv("PROMETHEUS_PASSWORD_FILE", str(secret))
    monkeypatch.delenv("PROMETHEUS_PASSWORD", raising=False)
    assert ext.env_or_file("PROMETHEUS_PASSWORD") == "from-file"
    monkeypatch.setenv("PROMETHEUS_PASSWORD", "direct")
    assert ext.env_or_file("PROMETHEUS_PASSWORD") == "direct"


def test_split_urls():
    assert ext.split_urls(" https://a:9095 , https://b:9095,") == ["https://a:9095", "https://b:9095"]


@patch("prometheus_mcp_server.server.requests.get")
def test_failover_on_connection_error_and_5xx(mock_get):
    config.url, config.fallback_urls = "http://a", ["http://b", "http://c"]
    mock_get.side_effect = [requests.exceptions.ConnectionError("down"), response(status=503), response()]
    assert make_prometheus_request("query", {"query": "up"}) == {"resultType": "vector", "result": []}
    assert [call.args[0] for call in mock_get.call_args_list] == [
        "http://a/api/v1/query", "http://b/api/v1/query", "http://c/api/v1/query",
    ]


@patch("prometheus_mcp_server.server.requests.get")
def test_no_failover_on_client_error(mock_get):
    config.url, config.fallback_urls = "http://a", ["http://b"]
    mock_get.return_value = response(status=400)
    with pytest.raises(requests.exceptions.HTTPError):
        make_prometheus_request("query", {"query": "bad("})
    assert mock_get.call_count == 1


@patch("prometheus_mcp_server.server.requests.get")
def test_sanitized_results_and_errors(mock_get):
    config.url, config.fallback_urls, config.sanitizer = "http://a", [], ext.Sanitizer()
    mock_get.return_value = response({"resultType": "vector", "result": [{
        "metric": {"__name__": "swarm_service_schedulable_replicas", "instance": "prodserver2.server:9100",
                   "cluster": "45a7e7e6-e487-11ef-9ba1-d45d64242597", "url": "https://10.0.0.1/x"},
        "value": [1797083874.1, "1"],
    }]})
    metric = make_prometheus_request("query", {"query": "up"})["result"][0]["metric"]
    assert metric == {"__name__": "swarm_service_schedulable_replicas", "instance": "prodserver2",
                      "cluster": "<redacted>", "url": "<url>"}

    mock_get.return_value = response(status=500)
    with pytest.raises(RuntimeError) as error:
        make_prometheus_request("query", {"query": "up"})
    assert "10.1.2.3" not in str(error.value) and "<url>" in str(error.value)


@pytest.mark.parametrize("raw, expected", [
    ("osd.3 on prodserver2.server (192.168.10.31:9100, [fe80::1])", "osd.3 on prodserver2 (<ip>, <ip>)"),
    ("mail admin@example.ch site chat.example.family", "mail <email> site <domain>"),
    ("mgr.prodserver2.islsel at 12:30:45 version 6.12.121", "mgr.prodserver2.islsel at 12:30:45 version 6.12.121"),
    ("token aZ9xQ8wE7rT6yU5iO4pA3sD2fG1hJ0kL", "token <redacted>"),
    ("node_filesystem_avail_bytes_2024_total_size", "node_filesystem_avail_bytes_2024_total_size"),
    ("line\x07break", "line break"),
])
def test_sanitizer_text(raw, expected):
    assert ext.Sanitizer().text(raw) == expected


def test_sanitizer_from_env(monkeypatch):
    monkeypatch.delenv("PROMETHEUS_SANITIZE_OUTPUT", raising=False)
    assert ext.sanitizer_from_env() is None
    monkeypatch.setenv("PROMETHEUS_SANITIZE_OUTPUT", "true")
    monkeypatch.setenv("PROMETHEUS_SANITIZE_INTERNAL_DOMAINS", "corp")
    sanitizer = ext.sanitizer_from_env()
    assert sanitizer.text("db1.corp and db2.server") == "db1 and db2.server"
