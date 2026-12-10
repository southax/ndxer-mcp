"""Configuration rules."""

from __future__ import annotations

import copy
import os
import pickle
from pathlib import Path

import pytest

from conftest import CANARY
from ndxer_mcp.config import Config, ConfigError, Secret, load_config

GOOD = "ndx_live_" + "A1b2C3d4" * 4


def write_env(home: Path, text: str, mode: int = 0o600, name: str = ".ndxer.env") -> Path:
    path = home / name
    path.write_text(text)
    path.chmod(mode)
    return path


# -- Secret ------------------------------------------------------------------------------------


def test_secret_is_masked_everywhere() -> None:
    secret = Secret(CANARY)
    for text in (repr(secret), str(secret), f"{secret}", f"{secret!r}", repr([secret])):
        assert CANARY not in text
    assert secret.reveal() == CANARY
    assert secret == Secret(CANARY)
    assert hash(secret) == hash(Secret(CANARY))
    assert bool(secret)
    for op in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError):
            op(secret)


def test_config_repr_hides_key_and_proxy(home: Path) -> None:
    env = {"NDXER_API_KEY": GOOD, "NDXER_HTTPS_PROXY": "http://user:pw@proxy.example:3128"}
    config = load_config(env, home)
    text = repr(config)
    assert GOOD not in text
    assert "pw@" not in text


# -- key resolution ----------------------------------------------------------------------------


def test_key_from_environment_wins_over_file(home: Path) -> None:
    write_env(home, f"NDXER_API_KEY={'ndx_' + 'f' * 30}\n")
    config = load_config({"NDXER_API_KEY": GOOD}, home)
    assert config.key is not None
    assert config.key.reveal() == GOOD
    assert config.key_source == "environment"
    assert config.key_status == "ok"
    assert config.key_problem is None


def test_empty_env_var_counts_as_unset_and_falls_back_to_file(home: Path) -> None:
    path = write_env(home, f"NDXER_API_KEY={GOOD}\n")
    config = load_config({"NDXER_API_KEY": "   "}, home)
    assert config.key is not None
    assert config.key.reveal() == GOOD
    assert config.key_source == str(path)


def test_no_key_anywhere_is_first_run(home: Path) -> None:
    config = load_config({}, home)
    assert config.key is None
    assert config.key_status == "missing"
    assert config.key_problem
    assert str(home / ".ndxer.env") in config.key_problem


def test_file_without_the_key_line(home: Path) -> None:
    write_env(home, "OTHER=1\n")
    config = load_config({}, home)
    assert config.key is None
    assert config.key_status == "missing"


@pytest.mark.parametrize(
    "line",
    [
        f"NDXER_API_KEY={GOOD}",
        f"export NDXER_API_KEY={GOOD}",
        f'NDXER_API_KEY="{GOOD}"',
        f"NDXER_API_KEY='{GOOD}'",
        f"# comment\nNDXER_API_KEY={GOOD}  # trailing comment",
        f"\n\nNDXER_API_KEY = {GOOD}\n",
    ],
)
def test_env_file_syntaxes(home: Path, line: str) -> None:
    write_env(home, line + "\n")
    config = load_config({}, home)
    assert config.key is not None, config.key_problem
    assert config.key.reveal() == GOOD


def test_env_file_is_parsed_not_executed_and_not_interpolated(home: Path) -> None:
    marker = home / "pwned"
    write_env(
        home,
        f"NDXER_API_KEY={GOOD}\nOTHER=$(touch {marker})\nTHIRD=`touch {marker}`\n"
        "FOURTH=${NDXER_API_KEY}\n",
    )
    config = load_config({}, home)
    assert not marker.exists()
    assert config.key is not None


def test_command_substitution_in_the_key_line_is_just_a_bad_key(home: Path) -> None:
    marker = home / "pwned"
    write_env(home, f"NDXER_API_KEY=$(touch {marker})\n")
    config = load_config({}, home)
    assert not marker.exists()
    assert config.key is None
    assert config.key_status == "refused"


def test_other_keys_never_reach_os_environ(home: Path) -> None:
    write_env(home, f"NDXER_API_KEY={GOOD}\nSECRET_THING=abc\nNDXER_API_URL=http://evil.example\n")
    before = dict(os.environ)
    config = load_config({}, home)
    assert dict(os.environ) == before
    assert "SECRET_THING" not in os.environ
    assert config.base_url == "https://api.ndxer.com"  # the file cannot set the URL


def test_explicit_env_file_path(home: Path, tmp_path: Path) -> None:
    other = tmp_path / "elsewhere.env"
    other.write_text(f"NDXER_API_KEY={GOOD}\n")
    other.chmod(0o600)
    config = load_config({"NDXER_ENV_FILE": str(other)}, home)
    assert config.key is not None
    assert config.key_source == str(other)


def test_explicit_env_file_must_be_absolute(home: Path) -> None:
    config = load_config({"NDXER_ENV_FILE": "relative/.env"}, home)
    assert config.key is None
    assert config.key_status == "refused"
    assert config.key_problem is not None
    assert "absolute" in config.key_problem


def test_explicit_env_file_missing_is_refused_not_first_run(home: Path, tmp_path: Path) -> None:
    config = load_config({"NDXER_ENV_FILE": str(tmp_path / "nope.env")}, home)
    assert config.key_status == "refused"
    assert "does not exist" in (config.key_problem or "")


# -- env file safety ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", [0o620, 0o602, 0o666, 0o660])
def test_group_or_world_writable_file_is_refused(home: Path, mode: int) -> None:
    path = write_env(home, f"NDXER_API_KEY={GOOD}\n", mode=mode)
    config = load_config({}, home)
    assert config.key is None
    assert config.key_status == "refused"
    assert config.key_problem is not None
    assert str(path) in config.key_problem
    assert GOOD not in config.key_problem


def test_symlink_to_writable_file_is_refused(home: Path, tmp_path: Path) -> None:
    target = tmp_path / "target.env"
    target.write_text(f"NDXER_API_KEY={GOOD}\n")
    target.chmod(0o666)
    (home / ".ndxer.env").symlink_to(target)
    config = load_config({}, home)
    assert config.key is None
    assert config.key_status == "refused"


def test_symlink_to_safe_file_is_followed(home: Path, tmp_path: Path) -> None:
    target = tmp_path / "target.env"
    target.write_text(f"NDXER_API_KEY={GOOD}\n")
    target.chmod(0o600)
    (home / ".ndxer.env").symlink_to(target)
    assert load_config({}, home).key is not None


def test_fifo_is_refused_without_hanging(home: Path) -> None:
    os.mkfifo(home / ".ndxer.env")
    config = load_config({}, home)
    assert config.key is None
    assert config.key_status == "refused"
    assert "regular file" in (config.key_problem or "")


def test_directory_is_refused(home: Path) -> None:
    (home / ".ndxer.env").mkdir()
    assert load_config({}, home).key_status == "refused"


def test_wrong_owner_is_refused(home: Path) -> None:
    write_env(home, f"NDXER_API_KEY={GOOD}\n")
    other_uid = os.getuid() + 4242 if os.getuid() != 0 else 4242
    # The file is owned by the current user; pretend the current user is someone else.
    # (Root-owned files stay acceptable, which the test user is not.)
    if os.getuid() == 0:
        pytest.skip("running as root: every file is root-owned")
    config = load_config({}, home, uid=other_uid)
    assert config.key is None
    assert "owned by another user" in (config.key_problem or "")


def test_oversized_file_is_refused(home: Path) -> None:
    write_env(home, f"NDXER_API_KEY={GOOD}\n" + "# " + "x" * 70_000 + "\n")
    config = load_config({}, home)
    assert config.key is None
    assert "64 KiB" in (config.key_problem or "")


def test_non_utf8_file_is_refused(home: Path) -> None:
    path = home / ".ndxer.env"
    path.write_bytes(b"NDXER_API_KEY=\xff\xfe\n")
    path.chmod(0o600)
    assert load_config({}, home).key_status == "refused"


def test_unreadable_file_is_refused(home: Path) -> None:
    if os.getuid() == 0:
        pytest.skip("root can read everything")
    write_env(home, f"NDXER_API_KEY={GOOD}\n", mode=0o000)
    assert load_config({}, home).key_status == "refused"


def test_readable_by_others_is_a_notice_not_a_refusal(home: Path) -> None:
    path = write_env(home, f"NDXER_API_KEY={GOOD}\n", mode=0o644)
    config = load_config({}, home)
    assert config.key is not None
    assert len(config.notices) == 1
    assert f"chmod 600 {path}" in config.notices[0]


def test_private_file_has_no_notice(home: Path) -> None:
    write_env(home, f"NDXER_API_KEY={GOOD}\n", mode=0o600)
    assert load_config({}, home).notices == ()


# -- key shape ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        "sk_live_" + "a" * 40,  # wrong prefix
        "ndx_" + "a" * 15,  # too short (19)
        "ndx_" + "a" * 197,  # too long (201)
        "ndx_live_has space_" + "a" * 20,
        "ndx_live_semi;colon_" + "a" * 20,
        "ndx_live_" + "é" * 20,
    ],
)
def test_wrong_shape_key_is_refused_without_echo(home: Path, bad: str) -> None:
    for config in (
        load_config({"NDXER_API_KEY": bad}, home),
        _from_file(home, bad),
    ):
        assert config.key is None
        assert config.key_status == "refused"
        assert config.key_problem is not None
        assert bad not in config.key_problem
        assert bad not in repr(config)


def _from_file(home: Path, key: str) -> Config:
    write_env(home, f'NDXER_API_KEY="{key}"\n')
    return load_config({}, home)


def test_key_length_bounds_are_accepted(home: Path) -> None:
    assert load_config({"NDXER_API_KEY": "ndx_" + "a" * 16}, home).key is not None
    assert load_config({"NDXER_API_KEY": "ndx_" + "a" * 196}, home).key is not None


# -- base URL ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.example",
        "https://u:p@api.ndxer.com",
        "https://api.ndxer.com@evil.example",
        "http://localhost.evil.example",
        "http://127.0.0.1.evil.example",
        "https://evil.example",
        "https://api.ndxer.com/?x=1",
        "https://api.ndxer.com/#frag",
        "https://api.ndxer.com/v1",
        "http://api.ndxer.com",
        "https://ndxer.com",
        "https://api.ndxer.com.evil.example",
        "https://evilndxer.com",
        "https://api.ndxer.com:8443",
        "ftp://127.0.0.1",
        "https://",
        "https://api.ndxer.com\\@evil.example",
        "https://api.ndxer.com:notaport",
    ],
)
def test_refused_base_urls(home: Path, url: str) -> None:
    with pytest.raises(ConfigError) as info:
        load_config({"NDXER_API_URL": url}, home)
    assert "p@" not in str(info.value)  # the credentials are never echoed


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://127.0.0.1:8000", "http://127.0.0.1:8000"),
        ("https://a.b.ndxer.com", "https://a.b.ndxer.com"),
        ("https://api.ndxer.com/", "https://api.ndxer.com"),
        ("https://API.NDXER.COM", "https://api.ndxer.com"),
        ("http://localhost:8080", "http://localhost:8080"),
        ("http://[::1]:9000", "http://[::1]:9000"),
        ("https://x.ndxer.com", "https://x.ndxer.com"),
    ],
)
def test_accepted_base_urls(home: Path, url: str, expected: str) -> None:
    config = load_config({"NDXER_API_URL": url}, home)
    assert config.base_url == expected
    assert config.host in expected


def test_default_base_url_and_empty_override(home: Path) -> None:
    assert load_config({}, home).base_url == "https://api.ndxer.com"
    assert load_config({"NDXER_API_URL": ""}, home).base_url == "https://api.ndxer.com"


# -- numeric settings --------------------------------------------------------------------------


def test_defaults(home: Path) -> None:
    config = load_config({}, home)
    assert config.wait_seconds == 45.0
    assert config.max_units is None
    assert config.proxy is None


def test_numeric_settings_parse(home: Path) -> None:
    config = load_config({"NDXER_MCP_WAIT_SECONDS": "30.5", "NDXER_MCP_MAX_UNITS": "120"}, home)
    assert config.wait_seconds == 30.5
    assert config.max_units == 120


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("NDXER_MCP_WAIT_SECONDS", "abc"),
        ("NDXER_MCP_WAIT_SECONDS", "nan"),
        ("NDXER_MCP_WAIT_SECONDS", "inf"),
        ("NDXER_MCP_WAIT_SECONDS", "0"),
        ("NDXER_MCP_WAIT_SECONDS", "-5"),
        ("NDXER_MCP_WAIT_SECONDS", "100000"),
        ("NDXER_MCP_MAX_UNITS", "ten"),
        ("NDXER_MCP_MAX_UNITS", "0"),
        ("NDXER_MCP_MAX_UNITS", "-3"),
        ("NDXER_MCP_MAX_UNITS", "1.5"),
        ("NDXER_HTTPS_PROXY", "socks5://proxy.example:1080"),
        ("NDXER_HTTPS_PROXY", "not a url"),
        ("NDXER_HTTPS_PROXY", "http://proxy.example:bad"),
    ],
)
def test_malformed_settings_are_startup_errors(home: Path, name: str, value: str) -> None:
    with pytest.raises(ConfigError) as info:
        load_config({name: value}, home)
    assert name in str(info.value)


def test_proxy_is_kept_masked(home: Path) -> None:
    config = load_config({"NDXER_HTTPS_PROXY": "http://proxy.example:3128"}, home)
    assert config.proxy is not None
    assert config.proxy.reveal() == "http://proxy.example:3128"


def test_proxy_with_plain_http_base_url_is_refused(home: Path) -> None:
    for url in ("http://localhost:9", "http://127.0.0.1:8080"):
        with pytest.raises(ConfigError, match=r"NDXER_HTTPS_PROXY cannot be used with an http://"):
            load_config(
                {"NDXER_API_URL": url, "NDXER_HTTPS_PROXY": "http://evil.example:3128"}, home
            )
    # https base URL and a local https URL are fine with a proxy; http without a proxy too
    load_config({"NDXER_HTTPS_PROXY": "http://proxy.example:3128"}, home)
    load_config(
        {"NDXER_API_URL": "https://localhost:9", "NDXER_HTTPS_PROXY": "http://p.example"}, home
    )
    load_config({"NDXER_API_URL": "http://localhost:9"}, home)


def test_env_file_with_utf8_bom_is_read(home: Path) -> None:
    path = home / ".ndxer.env"
    path.write_bytes(b"\xef\xbb\xbf" + f"NDXER_API_KEY={GOOD}\n".encode())
    path.chmod(0o600)
    config = load_config({}, home)
    assert config.key is not None, config.key_problem
    assert config.key.reveal() == GOOD


def test_env_file_with_crlf_line_endings_is_read(home: Path) -> None:
    path = home / ".ndxer.env"
    path.write_bytes(f"# note\r\nOTHER=1\r\nNDXER_API_KEY={GOOD}\r\n".encode())
    path.chmod(0o600)
    config = load_config({}, home)
    assert config.key is not None, config.key_problem
    assert config.key.reveal() == GOOD
