import urllib.error
import zipfile

import pytest

from triage_guard import fetch, paths
from triage_guard.catalog import DatasetMeta


def _meta(host, network):
    return DatasetMeta(id="SDWIN-T", title="t", techniques=[], tactics=[], host_links=host, network_links=network)


def test_404_is_not_retried(tmp_path, monkeypatch):
    calls = []

    def fake_urlopen(url, timeout):
        calls.append(url)
        raise urllib.error.HTTPError(url, 404, "Not Found", None, None)

    monkeypatch.setattr(fetch.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(fetch.time, "sleep", lambda s: None)
    with pytest.raises(urllib.error.HTTPError):
        fetch.download("https://x/missing.zip", tmp_path / "missing.zip")
    assert len(calls) == 1


def test_network_failure_does_not_block_host_logs(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "RAW", tmp_path)

    def fake_download(url, dest, retries=3):
        if "network" in url:
            raise urllib.error.HTTPError(url, 404, "Not Found", None, None)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(dest, "w") as zf:
            zf.writestr("events.json", "{}\n")
        return dest

    monkeypatch.setattr(fetch, "download", fake_download)
    out = fetch.fetch_dataset(_meta(["https://x/host/a.zip"], ["https://x/network/a.zip"]))
    assert [f.name for f in out["host"]] == ["events.json"]
    assert out["network"] == []
    assert len(out["warnings"]) == 1 and "404" in out["warnings"][0]


def test_host_failure_still_raises(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "RAW", tmp_path)

    def fake_download(url, dest, retries=3):
        raise urllib.error.HTTPError(url, 404, "Not Found", None, None)

    monkeypatch.setattr(fetch, "download", fake_download)
    with pytest.raises(urllib.error.HTTPError):
        fetch.fetch_dataset(_meta(["https://x/host/a.zip"], []))


def test_bare_json_link_is_used_directly(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "RAW", tmp_path)

    def fake_download(url, dest, retries=3):
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text("{}\n")
        return dest

    monkeypatch.setattr(fetch, "download", fake_download)
    out = fetch.fetch_dataset(_meta(["https://x/host/purplesharp.json"], []))
    assert [f.name for f in out["host"]] == ["purplesharp.json"]
