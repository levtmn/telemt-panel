from __future__ import annotations

from ipaddress import ip_network
from pathlib import Path

import pytest
from pydantic import ValidationError

from mtpanel.config import Settings, load_settings

PROD = {
    "base_url": "https://panel.example.com",
    "access": {"allowed_admin_ips": ["203.0.113.5"]},
}


def test_bare_ip_becomes_host_network() -> None:
    s = Settings.model_validate(PROD)
    assert s.access.allowed_admin_ips == [ip_network("203.0.113.5/32")]


def test_prod_requires_https_and_allowlist() -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate({**PROD, "base_url": "http://panel.example.com"})
    with pytest.raises(ValidationError):
        Settings.model_validate({"base_url": "https://panel.example.com"})


@pytest.mark.parametrize("bad", ["0.0.0.0/0", "::/0", "10.0.0.0/8"])
def test_rejects_default_route_or_broad_networks(bad: str) -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate({**PROD, "access": {"allowed_admin_ips": [bad]}})


def test_dev_may_be_plain_http_without_allowlist() -> None:
    s = Settings.model_validate({"env": "dev", "base_url": "http://127.0.0.1:8000"})
    assert not s.secure_cookies


def test_unknown_keys_are_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate({**PROD, "typo_key": 1})


def test_hub_must_be_in_awg_subnet() -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate({**PROD, "net": {"hub_awg_ip": "192.168.1.1"}})


def test_load_from_file_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = tmp_path / "m.toml"
    f.write_text(
        'base_url = "https://x.example.com"\n[access]\nallowed_admin_ips = ["198.51.100.7"]\n'
    )
    monkeypatch.setenv("MTPANEL_CONFIG", str(f))
    assert load_settings().base_origin == "https://x.example.com"


def test_derived_paths() -> None:
    s = Settings.model_validate(PROD)
    assert s.paths.db_path == Path("/var/lib/mtpanel/mtpanel.db")
    assert s.paths.backups_dir == Path("/var/lib/mtpanel/backups")
