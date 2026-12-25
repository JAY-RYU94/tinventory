"""설정 읽기: 토큰 검사, 보낼 곳 고르기, 잘못된 값."""
import json

import pytest

from swinventory.agent.config import AgentConfig, ConfigError, parse_token

BOM = "\ufeff"


def load(tmp_path, *, env=None, cli=None, **file):
    path = tmp_path / "agent.json"
    path.write_text(json.dumps(file), encoding="utf-8")
    return AgentConfig.load(str(path), env or {}, cli or {})


def test_env_overrides_config(tmp_path):
    cfg = load(tmp_path, server_url="https://file", spool_path="/tmp/file.db",
               env={"SWINV_SERVER_URL": "https://env", "SWINV_TOKEN": "t"}, cli={"spool_path": "/tmp/cli.db"})
    assert (cfg.server_url, cfg.read_token(), cfg.spool_path) == ("https://env", "t", "/tmp/cli.db")


# --- 토큰 -----------------------------------------------------------------

@pytest.mark.parametrize("text", ["tok-1", "tok-1\n", "  tok-1\r\n\n", BOM + "tok-1\r\n", BOM + "\n tok-1"])
def test_token_may_have_a_bom_and_surrounding_blanks(text):
    assert parse_token(text, "토큰 파일") == "tok-1"


@pytest.mark.parametrize(("text", "problem"), [
    ("NEWTOKEN\nOLDTOKEN\n", "여러 줄이 있습니다. 새 토큰 한 줄만 남기세요"),
    ("NEWTOKEN\r\n\r\nOLDTOKEN", "여러 줄이 있습니다"),
    ("NEWTOKEN OLDTOKEN", "공백이나"), ("NEWTOKEN\tOLDTOKEN", "공백이나"), ("NEWTOKEN\x00", "공백이나"),
    ("NEWTOKEN토큰", "공백이나"), ("NEWTOKEN" + BOM, "공백이나"), ("NEWTOKEN\u200b", "공백이나"),
    ("", "토큰이 없습니다"), (" \n", "토큰이 없습니다"), (BOM, "토큰이 없습니다"),
])
def test_bad_token_is_explained_without_showing_it(text, problem):
    with pytest.raises(ConfigError, match=problem) as error:
        parse_token(text, "토큰 파일(/etc/swinventory/token)")
    assert "/etc/swinventory/token" in str(error.value) and "TOKEN" not in str(error.value)


def test_every_place_a_token_comes_from_is_checked(tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text("NEWTOKEN\nOLDTOKEN\n")
    for cfg in (load(tmp_path, token_file=str(token_file)), load(tmp_path, token="NEWTOKEN\nOLDTOKEN"),
                load(tmp_path, env={"SWINV_TOKEN": "NEWTOKEN\nOLDTOKEN"})):
        with pytest.raises(ConfigError, match="여러 줄") as error:
            cfg.read_token()
        assert "TOKEN" not in str(error.value).replace("SWINV_TOKEN", "")


def test_token_file_that_cannot_be_used_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError, match="no-such-file"):
        load(tmp_path, token_file=str(tmp_path / "no-such-file")).read_token()
    (tmp_path / "utf16").write_text("tok-1\n", encoding="utf-16")
    with pytest.raises(ConfigError, match="utf16.*UTF-8"):
        load(tmp_path, token_file=str(tmp_path / "utf16")).read_token()
    with pytest.raises(ConfigError, match="토큰이 없습니다"):
        load(tmp_path).read_token()


# --- 둘 중 하나만 쓰는 설정 ---------------------------------------------------

@pytest.mark.parametrize(("file", "env", "cli", "expected"), [
    ({"server_url": "https://a"}, {}, {"json_dir": "/out"}, (None, "/out")),
    ({"json_dir": "/out"}, {}, {"server_url": "https://a"}, ("https://a", None)),
    ({"server_url": "https://a"}, {"SWINV_JSON_DIR": "/env"}, {}, (None, "/env")),
    ({"json_dir": "/file"}, {"SWINV_SERVER_URL": "https://env"}, {"json_dir": "/out"}, (None, "/out")),
    ({"server_url": "https://a"}, {"SWINV_JSON_DIR": ""}, {}, ("https://a", "")),
])
def test_destination_chosen_closer_to_the_user_wins(tmp_path, file, env, cli, expected):
    cfg = load(tmp_path, env=env, cli=cli, **file)
    assert (cfg.server_url, cfg.json_dir) == expected


def test_token_file_in_the_environment_replaces_a_token_in_the_file(tmp_path):
    (tmp_path / "new").write_text("new-token")
    assert load(tmp_path, token="old-token", env={"SWINV_TOKEN_FILE": str(tmp_path / "new")}).read_token() == "new-token"
    assert load(tmp_path, token_file="/nowhere", env={"SWINV_TOKEN": "new-token"}).read_token() == "new-token"


@pytest.mark.parametrize("where", ["file", "env", "cli"])
@pytest.mark.parametrize("pair", [{"server_url": "https://a", "json_dir": "/out"}, {"token": "a", "token_file": "/b"}])
def test_choosing_both_in_one_place_is_an_error(tmp_path, where, pair):
    given = {"file": pair, "env": {"env": {f"SWINV_{k.upper()}": v for k, v in pair.items()}}, "cli": {"cli": pair}}[where]
    with pytest.raises(ConfigError, match="하나만 남기세요"):
        load(tmp_path, **given)


# --- 잘못된 값 --------------------------------------------------------------

def test_missing_destination_is_an_error():
    with pytest.raises(ConfigError, match="보낼 곳이 없습니다"):
        AgentConfig.load(None, {}, {}).validate()
    with pytest.raises(ConfigError, match="server_url 이 필요합니다"):
        AgentConfig.load(None, {}, {"json_dir": "/out"}).validate(need_server=True)


def test_plain_http_needs_an_explicit_flag(tmp_path):
    with pytest.raises(ConfigError, match="https"):
        load(tmp_path, server_url="http://127.0.0.1:8000").validate()
    load(tmp_path, server_url="http://127.0.0.1:8000", allow_insecure_http=True).validate()


@pytest.mark.parametrize("url", ["https://", "https://host:port", "https://host:99999", "https://[bad", "https://user:SECRET@host", "https://host/?a=1", "https://host?",
                                 "https://host/#a", "https://host:0", "https://ho st", "https://host\n", "ftp://host", "host",
                                 "https://a..b", "https://" + "a" * 64 + ".com", "https://서버.example.com", "https://host/경로"])
def test_an_address_that_can_never_work_is_a_config_error(tmp_path, url):
    """연결 실패로 다루면 고칠 때까지 보관만 하면서 성공으로 끝난다."""
    with pytest.raises(ConfigError) as error:
        load(tmp_path, server_url=url).validate()
    assert "SECRET" not in str(error.value)


@pytest.mark.parametrize("url", ["https://inv.example.com", "https://inv.example.com.", "https://inv.example.com:8443/base/", "https://xn--9t4b11yi5a.kr",
                                 "https://inv_1.local", "https://[::1]:8443", "https://10.0.0.5"])
def test_usual_addresses_are_accepted(tmp_path, url):
    load(tmp_path, server_url=url).validate()


@pytest.mark.parametrize(("content", "problem"), [
    ("[1, 2]", "객체"), ('"text"', "객체"), ("{broken", "읽지 못했습니다"), ('{"sever_url": "https://a"}', "sever_url"),
    ('{"server_url": 5}', "server_url"), ('{"timeout": "soon"}', "숫자"), ('{"spool_max_items": 0}', "1 이상"),
    ('{"timeout": 0}', "3600 이하"), ('{"timeout": NaN}', "3600 이하"), ('{"timeout": 30000}', "3600 이하"),      # 밀리초로 적은 값
])
def test_config_file_mistakes_are_config_errors(tmp_path, content, problem):
    path = tmp_path / "agent.json"
    path.write_text(content)
    with pytest.raises(ConfigError, match=problem):
        AgentConfig.load(str(path), {}, {})


def test_config_file_may_start_with_a_bom(tmp_path):
    path = tmp_path / "agent.json"
    path.write_text('{"server_url": "https://a"}', encoding="utf-8-sig")
    assert AgentConfig.load(str(path), {}, {}).server_url == "https://a"
