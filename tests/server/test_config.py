"""서버 환경변수: 잘못된 값은 기동 때 모두 모아 알리고 거부한다. 오류 문구에 비밀값을 싣지 않는다."""
from __future__ import annotations

import re
import subprocess
from dataclasses import fields
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from swinventory.agent.config import AgentConfig
from swinventory.server.cli import main
from swinventory.server.config import ConfigError, ServerConfig
from swinventory.server.secrets import KEY_HINT

TOKEN = "r" * 32
BASE = {"SWINV_DB_URL": "sqlite://", "SWINV_READ_TOKENS": TOKEN}
ROOT = Path(__file__).resolve().parents[2]


def test_defaults_match_the_documented_values():
    c = ServerConfig.from_env({})
    assert (c.db_url, c.stale_after_hours, c.max_body_bytes) == ("sqlite:///swinventory.db", 48.0, 32 * 1024 * 1024)
    assert (c.statement_timeout_ms, c.api_docs_enabled, c.osv_enabled, c.allow_self_approval) == (30_000, False, True, True)
    assert (c.host, c.port, c.trusted_proxies, c.ingest_tokens) == ("127.0.0.1", 8000, (), ())


def test_values_are_parsed_into_types():
    c = ServerConfig.from_env({
        **BASE, "SWINV_INGEST_TOKENS": f" {'a' * 20} , {'b' * 20},", "SWINV_REQUIRE_SCOPED_INGEST": "Off", "SWINV_STALE_AFTER_HOURS": "1.5",
        "SWINV_TRUSTED_PROXIES": "10.0.0.1, 172.16.0.0/12,fd00::/8", "SWINV_AI_ENDPOINT_ALLOWLIST": "LLM.corp.example, gw.corp.example",
        "SWINV_PUBLIC_URL": "https://inventory.corp.example/", "SWINV_OSV_ENABLED": "no", "SWINV_OSV_EXCLUDE": "@corp/*, internal-*",
        "SWINV_PORT": "9000",
    })
    assert c.ingest_tokens == ("a" * 20, "b" * 20) and c.require_scoped_ingest is False and c.stale_after_hours == 1.5
    assert c.trusted_proxies == ("10.0.0.1", "172.16.0.0/12", "fd00::/8")
    assert c.ai_endpoint_allowlist == ("LLM.corp.example", "gw.corp.example") and c.public_url == "https://inventory.corp.example"
    assert c.osv_enabled is False and c.osv_exclude == ("@corp/*", "internal-*") and c.port == 9000


def test_shared_token_cannot_report_unless_the_operator_allows_it():
    """공용 토큰 하나로 다른 서버의 상태를 덮어쓸 수 있으므로 기본은 막는다."""
    assert ServerConfig.from_env(BASE).api_settings().require_scoped_ingest is True


@pytest.mark.parametrize("name, bad", [
    ("SWINV_REQUIRE_SCOPED_INGEST", "enabled"), ("SWINV_API_DOCS_ENABLED", "2"), ("SWINV_OSV_ENABLED", "네"),
    ("SWINV_STALE_AFTER_HOURS", "nan"), ("SWINV_STALE_AFTER_HOURS", "inf"), ("SWINV_STALE_AFTER_HOURS", "0"), ("SWINV_STALE_AFTER_HOURS", "이틀"),
    ("SWINV_MAX_BODY_BYTES", "-1"), ("SWINV_MAX_BODY_BYTES", "32MB"), ("SWINV_DB_STATEMENT_TIMEOUT_MS", "-5"),
    ("SWINV_PORT", "70000"), ("SWINV_SECRET_KEY", "not-a-fernet-key"), ("SWINV_SECRET_KEY_PREVIOUS", "not-a-fernet-key"),
    ("SWINV_JWT_SECRET", "short"), ("SWINV_JWT_SECRET_PREVIOUS", "short"), ("SWINV_TRUSTED_PROXIES", "proxy.corp"), ("SWINV_TRUSTED_PROXIES", "10.0.0.1/8"),
    ("SWINV_TRUSTED_PROXIES", "0.0.0.0/0"), ("SWINV_TRUSTED_PROXIES", "10.0.0.1,::/0"),
    ("SWINV_TRUSTED_PROXIES", "::ffff:10.0.0.2"), ("SWINV_TRUSTED_PROXIES", "10.0.0.1,::ffff:0:0/96"),
    ("SWINV_PUBLIC_URL", "http://inventory.corp.example"), ("SWINV_PUBLIC_URL", "https://u:p@inventory.corp.example"),
    ("SWINV_ADMIN_TOKENS", "짧지않은-한글-토큰-값입니다-스무자"), ("SWINV_READ_TOKENS", "short"), ("SWINV_INGEST_TOKENS", "has space inside token"),
    ("SWINV_AI_ENDPOINT_ALLOWLIST", "https://llm.corp.example/v1"), ("SWINV_DB_URL", "no-scheme"), ("SWINV_OSV_EXCLUDE", "a" * 300),
])
def test_unusable_value_is_refused_and_named(name, bad):
    with pytest.raises(ConfigError) as caught:
        ServerConfig.from_env({**BASE, name: bad})
    message = str(caught.value)
    assert name in message
    assert len(bad) < 4 or bad not in message, "이름은 알리되 값(비밀일 수 있다)은 싣지 않는다"


@pytest.mark.parametrize("name", ["SWINV_SECRET_KEY", "SWINV_SECRET_KEY_PREVIOUS"])
def test_a_malformed_key_tells_how_to_make_one(name):
    with pytest.raises(ConfigError, match=re.escape(KEY_HINT)):
        ServerConfig.from_env({**BASE, name: "not-a-fernet-key"})
    assert f"# 생성: {KEY_HINT}\n" in (ROOT / ".env.example").read_text(encoding="utf-8")
    ServerConfig.from_env({**BASE, name: subprocess.run(["sh", "-c", KEY_HINT], capture_output=True, text=True, check=True).stdout.strip()})


def test_every_problem_is_reported_at_once():
    with pytest.raises(ConfigError) as caught:
        ServerConfig.from_env({"SWINV_PORT": "x", "SWINV_STALE_AFTER_HOURS": "nan", "SWINV_JWT_SECRET": "short"})
    assert all(n in str(caught.value) for n in ("SWINV_PORT", "SWINV_STALE_AFTER_HOURS", "SWINV_JWT_SECRET"))


def test_env_file_comment_read_as_a_value_is_refused():
    """Docker Compose 는 `이름=   # 설명` 에서 설명을 값으로 넘긴다. 저장소에 공개된 문장이 비밀번호가 되면 안 된다."""
    for name in ("SWINV_ADMIN_PASSWORD", "SWINV_INGEST_TOKENS", "SWINV_DB_PASSWORD", "SWINV_PUBLIC_URL"):
        with pytest.raises(ConfigError, match="별도 줄"):
            ServerConfig.from_env({**BASE, "SWINV_ADMIN_USERNAME": "root", "SWINV_ADMIN_PASSWORD": "p" * 16, name: "# 12~128자. 설명 문장"})


def test_admin_account_needs_both_values_and_the_account_rules():
    with pytest.raises(ConfigError, match="SWINV_ADMIN_PASSWORD"):
        ServerConfig.from_env({**BASE, "SWINV_ADMIN_USERNAME": "root"})
    with pytest.raises(ConfigError, match="SWINV_ADMIN_USERNAME"):
        ServerConfig.from_env({**BASE, "SWINV_ADMIN_USERNAME": "한글", "SWINV_ADMIN_PASSWORD": "p" * 16})
    with pytest.raises(ConfigError, match="SWINV_ADMIN_PASSWORD"):
        ServerConfig.from_env({**BASE, "SWINV_ADMIN_USERNAME": "root", "SWINV_ADMIN_PASSWORD": "short"})


@pytest.mark.parametrize("typo, meant", [("SWINV_REQUIRE_SCOPED_INGST", "SWINV_REQUIRE_SCOPED_INGEST"), ("SWINV_TRUSTED_PROXY", "SWINV_TRUSTED_PROXIES"),
                                         ("SWINV_ADMIN_PASS", "SWINV_ADMIN_PASSWORD")])
def test_misspelled_name_is_refused(typo, meant):
    with pytest.raises(ConfigError, match=f"{typo}: .*{meant} "):
        ServerConfig.from_env({**BASE, typo: "10.0.0.1"})


def test_names_that_belong_to_the_agent_or_compose_are_ignored():
    agent = {f"SWINV_{f.name.upper()}": "x" for f in fields(AgentConfig)}
    ServerConfig.from_env({**agent, **BASE, "SWINV_BIND": "0.0.0.0", "SWINV_MEMORY_LIMIT": "2g", "SWINV_TEST_DB_URL": "x", "PATH": "/bin"})


def test_db_password_is_inserted_without_escaping_rules():
    c = ServerConfig.from_env({"SWINV_DB_URL": "postgresql+psycopg://swinv@db:5432/swinv", "SWINV_DB_PASSWORD": "p@ss%/:#word"})
    from sqlalchemy.engine import make_url

    parsed = make_url(c.database_url())
    assert (parsed.password, parsed.host, parsed.database) == ("p@ss%/:#word", "db", "swinv")
    assert "p@ss" not in repr(c), "설정 객체를 로그에 남겨도 비밀이 나오지 않는다"


@pytest.mark.parametrize("password", ["first@second", "first@second/third", "first@second?third", "first@second:third", "first@[second]third"])
def test_db_url_that_would_put_part_of_the_password_in_the_host_name_is_refused(password):
    """`@` 뒤의 비밀번호가 호스트나 DB 의 이름이 되고, 접속 오류가 그 이름을 로그에 적는다."""
    with pytest.raises(ConfigError, match="SWINV_DB_PASSWORD") as caught:
        ServerConfig.from_env({**BASE, "SWINV_DB_URL": f"postgresql+psycopg://swinv:{password}@db:5432/swinv"})
    assert not [part for part in ("first", "second", "third") if part in str(caught.value)]


def test_db_url_with_an_at_sign_elsewhere_is_accepted():
    for url in ("postgresql+psycopg://swinv:first%40second@db:5432/swinv", "postgresql+psycopg://swinv@corp:first@db:5432/swinv",
                "sqlite:////srv/team@corp/v1@2026/swinv.db"):
        assert ServerConfig.from_env({**BASE, "SWINV_DB_URL": url}).db_url == url


def test_malformed_db_url_is_reported_without_its_password():
    """호스트를 빠뜨리면 비밀번호가 포트의 자리에 온다."""
    with pytest.raises(ConfigError, match="SWINV_DB_URL: SQLAlchemy 주소 형식이 아닙니다") as caught:
        ServerConfig.from_env({**BASE, "SWINV_DB_URL": "postgresql+psycopg://swinv:first"})
    assert "first" not in str(caught.value)


def test_secrets_never_appear_in_repr():
    key = Fernet.generate_key().decode()
    c = ServerConfig.from_env({**BASE, "SWINV_SECRET_KEY": key, "SWINV_JWT_SECRET": "j" * 40, "SWINV_NVD_API_KEY": "nvd-secret-value", "SWINV_ADMIN_TOKENS": "d" * 20})
    assert not [s for s in (key, "j" * 40, "nvd-secret-value", "d" * 20, TOKEN) if s in repr(c)]


@pytest.mark.parametrize("command", [["serve"], ["prune", "--event-days", "10"]])
def test_commands_refuse_to_run_with_a_bad_setting(capsys, command):
    assert main(command, env={**BASE, "SWINV_REQUIRE_SCOPED_INGEST": "enabled"}, run=lambda *a, **k: pytest.fail("기동하면 안 된다")) == 2
    assert "SWINV_REQUIRE_SCOPED_INGEST" in capsys.readouterr().err


def test_every_server_setting_is_documented_in_the_example_file():
    documented = set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]+)=", (ROOT / ".env.example").read_text(encoding="utf-8"), re.M))
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    fixed_by_compose = {"SWINV_DB_URL", "SWINV_DB_PASSWORD", "SWINV_AGENT_DIR", "SWINV_SECRET_FILE", "SWINV_HOST", "SWINV_PORT"}
    names = {s.name for s in ServerConfig.settings()}
    assert names - fixed_by_compose <= documented, sorted(names - fixed_by_compose - documented)
    assert [n for n in sorted(names - {"SWINV_AGENT_DIR", "SWINV_HOST", "SWINV_PORT", "SWINV_SECRET_FILE"}) if f"{n}:" not in compose] == []


def test_example_file_has_no_value_on_a_comment_line():
    """값이 비었을 때 같은 줄의 설명이 값이 된다."""
    lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    assert [line for line in lines if re.match(r"^#?[A-Z][A-Z0-9_]+=.*\s#", line)] == []
