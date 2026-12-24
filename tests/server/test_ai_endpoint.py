"""AI 연결 주소의 검사와, 주소가 바뀔 때 저장된 비밀값을 어디까지 쓰는지."""
import json

import pytest
from cryptography.fernet import Fernet

from swinventory.server.secrets import SecretBox
from tests.server.ai import AD, GOOD, KEY, FakeLlm, configure, make_client, save

HOSTS = ("llm.corp.example", "Other.corp.example.", "[::1]", "10.0.0.5", "xn--vv4b11d.corp.example", "xn--fa-hia.example", "xn--a.example",
         "169.254.169.254", "[fe80::1]", "[::ffff:169.254.169.254]", "metadata.google.internal", "999.1.1.1", "2852039166", "0xa9fea9fe")
OFFICIAL = {"base_url": "https://api.openai.com/v1", "trust_zone": "external"}
KEYLESS = {"api_key": None}


@pytest.fixture
def llm():
    return FakeLlm()


@pytest.fixture
def client(repo, clock, llm):
    return make_client(repo, clock, llm, SecretBox(Fernet.generate_key()), allowlist=HOSTS)


@pytest.fixture
def env_client(repo, clock, llm):
    """환경변수로 OpenAI 키를 준 배포. 값 끝의 개행은 비밀 파일을 그대로 옮길 때 흔히 붙는다."""
    return make_client(repo, clock, llm, SecretBox(Fernet.generate_key()), allowlist=HOSTS, env={"OPENAI_API_KEY": "sk-from-env\r\n"})


def used(client, llm) -> tuple[str, str]:
    """지금 설정으로 AI 를 부를 때의 주소와 API 키."""
    test = client.post("/v1/settings/ai/test", headers=AD).json()
    assert test["ok"] is True, test
    return llm.config.base_url, llm.config.api_key


def rejected(client, **override) -> str:
    """저장을 거절한 이유. 저장된 설정은 그대로여야 한다."""
    before = client.get("/v1/settings/ai", headers=AD).json()
    response = save(client, **override)
    assert response.status_code == 422, response.text
    assert client.get("/v1/settings/ai", headers=AD).json() == before
    return response.json()["detail"]


# --- 주소 -------------------------------------------------------------------

def short(value) -> str:
    return ascii(value)[:50]


@pytest.mark.parametrize("typed,stored", [
    ("https://llm.corp.example/v1", "https://llm.corp.example/v1"),
    ("  https://llm.corp.example/v1 \n", "https://llm.corp.example/v1"),
    ("\u3000https://llm.corp.example/v1/\t", "https://llm.corp.example/v1"),
    ("HTTPS://LLM.corp.example.:443/v1//", "https://llm.corp.example/v1"),
    ("http://llm.corp.example:80", "http://llm.corp.example"),
    ("http://llm.corp.example:443/", "http://llm.corp.example:443"),
    ("https://llm.corp.example:8443/api/openai/v1", "https://llm.corp.example:8443/api/openai/v1"),
    ("http://[::1]:8000/v1", "http://[::1]:8000/v1"),
    ("http://10.0.0.5:11434/v1", "http://10.0.0.5:11434/v1"),
    ("https://예시.corp.example/v1", "https://xn--vv4b11d.corp.example/v1"),
    ("https://xn--vv4b11d.corp.example/v1", "https://xn--vv4b11d.corp.example/v1"),
    ("https://faß.example/v1", "https://xn--fa-hia.example/v1"),   # 옛 규칙(IDNA 2003)으로 바꾸면 다른 도메인인 fass.example 이 된다
    ("https://xn--fa-hia.example/v1", "https://xn--fa-hia.example/v1"),
    ("https://llm.corp.example/models/gpt-oss/v1", "https://llm.corp.example/models/gpt-oss/v1"),
    ("https://llm.corp.example/deploy/a%20b;v=1/v1", "https://llm.corp.example/deploy/a%20b;v=1/v1"),
    ("https://llm.corp.example/한글/v1", "https://llm.corp.example/%ED%95%9C%EA%B8%80/v1"),
    ("https://llm.corp.example/v0/../v1/.", "https://llm.corp.example/v1"),
    ("https://llm.corp.example/" + "a" * 475, "https://llm.corp.example/" + "a" * 475),
], ids=short)
def test_an_address_is_stored_and_called_in_one_normal_form(client, llm, typed, stored):
    assert configure(client, base_url=typed)["base_url"] == stored
    assert used(client, llm)[0] == stored


@pytest.mark.parametrize("typed,said", [
    ("https://llm.corp.example/v 1", "공백"), ("https://llm.corp.example /v1", "공백"), ("https://llm.corp\n.example/v1", "공백"),
    ("https://llm.corp.example/v1\u200b", "보이지 않는 글자"), ("https://llm.corp.example/v1\x00", "보이지 않는 글자"),
    ("https://llm.corp.example/v1?api-version=2026-01-01", "뒤의 값"), ("https://llm.corp.example/v1?", "뒤의 값"), ("https://llm.corp.example/v1#top", "뒤의 값"),
    ("", "올바른 주소"), ("  ", "올바른 주소"), ("llm.corp.example/v1", "올바른 주소"), ("ftp://llm.corp.example/v1", "올바른 주소"), ("https://", "올바른 주소"),
    ("https:///v1", "올바른 주소"),
    ("https://llm.corp.example:0/v1", "1~65535"), ("https://llm.corp.example:65536/v1", "1~65535"), ("https://llm.corp.example:port/v1", "1~65535"),
    ("https://[::1/v1", "올바른 주소"), ("https://llm..example/v1", "올바른 주소"), ("https://999.1.1.1/v1", "올바른 주소"), ("https://llm.corp.example\\v1", "올바른 주소"),
    ("https://xn--a.example/v1", "올바른 주소"),
    ("https://llm.corp.example/" + "a" * 476, "500자"), ("https://llm.corp.example/" + "가" * 60, "500자"),   # 한글 한 글자는 9자로 바뀌어 저장된다
], ids=short)
def test_an_address_that_cannot_work_is_rejected_with_an_example(client, typed, said):
    message = rejected(client, base_url=typed)
    assert said in message and message.endswith("예: https://llm.corp.example/v1"), message


@pytest.mark.parametrize("typed,api_path,right", [
    ("https://llm.corp.example/v1/chat/completions", "/chat/completions", "https://llm.corp.example/v1"),
    ("https://LLM.corp.example:8443/v1/Chat/Completions/", "/chat/completions", "https://llm.corp.example:8443/v1"),
    ("https://llm.corp.example/v1/./chat/completions", "/chat/completions", "https://llm.corp.example/v1"),
    ("https://llm.corp.example/v1/completions", "/completions", "https://llm.corp.example/v1"),
    ("https://llm.corp.example/v1/models", "/models", "https://llm.corp.example/v1"),
    ("https://llm.corp.example/openai/responses", "/responses", "https://llm.corp.example/openai"),
    ("https://llm.corp.example/embeddings", "/embeddings", "https://llm.corp.example"),
])
def test_a_full_api_address_is_rejected_with_the_part_to_enter(client, typed, api_path, right):
    message = rejected(client, base_url=typed)
    assert f"엔드포인트는 {api_path} 앞까지만" in message and message.endswith(f"예: {right}"), message
    configure(client, base_url=right)


@pytest.mark.parametrize("typed", ["https://user:hunter2@llm.corp.example/v1", "https://:hunter2@llm.corp.example/v1", "https://llm.corp.example/v1?api_key=hunter2",
                                   "https://llm.corp.example/v1?x=hunter2", "https://llm.corp.example/v1#hunter2", "https://user:hun ter2@llm.corp.example/v1"])
def test_credentials_in_the_address_are_rejected_without_repeating_them(client, typed):
    message = rejected(client, base_url=typed)
    assert "hunter2" not in message and "ter2" not in message and ("API 키" in message or "공백" in message)


@pytest.mark.parametrize("typed", ["http://169.254.169.254/v1", "http://[fe80::1]/v1", "http://[::ffff:169.254.169.254]/v1", "http://metadata.google.internal./v1"])
def test_cloud_metadata_is_refused_even_when_allowed(client, typed):
    assert "메타데이터" in rejected(client, base_url=typed)


@pytest.mark.parametrize("typed", ["http://2852039166/v1", "http://0xa9fea9fe/v1"])
def test_an_ip_written_as_a_number_is_refused_even_when_allowed(client, typed):
    """운영체제는 169.254.169.254 로 읽지만, 문자열만 보면 메타데이터 주소인지 알 수 없다."""
    assert "올바른 주소" in rejected(client, base_url=typed)


@pytest.mark.parametrize("override,reason", [
    ({"base_url": "https://evil.example.net/v1"}, "SWINV_AI_ENDPOINT_ALLOWLIST"), ({"base_url": "https://llm.corp.example.evil.net/v1"}, "SWINV_AI_ENDPOINT_ALLOWLIST"),
    ({**OFFICIAL, "trust_zone": "internal"}, "external"), ({"base_url": "http://llm.corp.example/v1", "trust_zone": "external"}, "https"),
    ({"trust_zone": "external", "verify_ssl": False}, "TLS"),
])
def test_the_trust_zone_and_the_allowlist_decide_where_requests_may_go(client, override, reason):
    assert reason in rejected(client, **override)


def test_a_blank_model_is_rejected_and_spaces_around_values_are_dropped(client, llm):
    assert save(client, model="   ").status_code == 422
    saved = configure(client, model=" gpt-oss ", api_key=f" {KEY}\n", ca_file="  ")
    assert saved["model"] == "gpt-oss" and saved["ca_file"] is None
    assert used(client, llm)[1] == KEY and llm.config.model == "gpt-oss"


@pytest.mark.parametrize("key", ["sk-한글", "sk-a b", "sk-a\u200b", "sk-caf\xe9", "sk-\x7f"])
def test_a_key_that_cannot_be_sent_is_rejected_when_saved(client, key):
    message = rejected(client, api_key=key)
    assert "API 키" in message and key not in message


def test_a_key_that_looks_like_stored_ciphertext_is_kept_literally(client, llm):
    configure(client, api_key="enc:v1:from-provider")
    assert used(client, llm)[1] == "enc:v1:from-provider"


def test_the_output_limit_can_be_raised_for_reasoning_models(client, llm):
    assert configure(client, max_tokens=128_000)["max_tokens"] == 128_000
    assert save(client, max_tokens=128_001).status_code == 422


# --- 저장된 비밀값 ----------------------------------------------------------

@pytest.mark.parametrize("current,moved", [
    ("https://llm.corp.example/v1", "https://other.corp.example/v1"), ("https://llm.corp.example:8443/v1", "http://llm.corp.example:8443/v1"),
    ("https://llm.corp.example/v1", "https://llm.corp.example:8443/v1"),
], ids=["호스트", "scheme", "포트"])
def test_a_stored_key_is_not_carried_to_another_server(client, llm, current, moved):
    configure(client, base_url=current)
    for blank in ({"api_key": None}, {"api_key": ""}, {"api_key": "  "}):
        message = rejected(client, base_url=moved, **blank)
        assert "새 엔드포인트" in message and "API 키" in message and KEY not in message
    assert used(client, llm) == (current, KEY)

    configure(client, base_url=moved, api_key="sk-for-new-server")
    assert used(client, llm) == (moved, "sk-for-new-server")


def test_a_stored_key_can_be_cleared_while_moving(client, llm):
    configure(client)
    assert configure(client, base_url="https://other.corp.example/v1", api_key=None, clear_api_key=True)["has_api_key"] is False
    assert used(client, llm) == ("https://other.corp.example/v1", "")


@pytest.mark.parametrize("same", ["https://llm.corp.example/v2", "https://LLM.corp.example:443/v1/", " https://llm.corp.example. "])
def test_a_stored_key_stays_on_the_same_server(client, llm, same):
    configure(client)
    configure(client, base_url=same, api_key=None)
    assert used(client, llm)[1] == KEY


def test_every_kept_secret_is_named_when_moving(client):
    configure(client, extra_headers=[{"name": "X-Gateway-Key", "value": "a"}, {"name": "X-Org", "value": "b"}])
    elsewhere = {"base_url": "https://other.corp.example/v1"}
    message = rejected(client, **elsewhere, api_key=None, extra_headers=[{"name": "x-gateway-key", "value": None}, {"name": "X-Org", "value": "new"}])
    assert "API 키" in message and "x-gateway-key" in message and "X-Org" not in message
    message = rejected(client, **elsewhere, extra_headers=[{"name": "X-Org", "value": None}])
    assert "API 키" not in message and "X-Org" in message
    message = rejected(client, **elsewhere)                        # 헤더 목록을 생략하면 저장된 헤더를 유지한다는 뜻이다
    assert "X-Gateway-Key" in message and "X-Org" in message
    configure(client, **elsewhere, extra_headers=[{"name": "X-New", "value": None}])


def test_omitted_header_settings_stay_as_they_are(client, llm):
    """모델만 바꾸는 API 호출이 추가 헤더와 인증 헤더 선택을 지우면 안 된다."""
    external = {"trust_zone": "external", **KEYLESS}
    configure(client, **external, extra_headers=[{"name": "X-Credential", "value": "credential-1"}], auth_header="X-Credential")
    saved = configure(client, **external, model="gpt-next")
    assert saved["auth_header"] == "X-Credential" and saved["extra_headers"] == [{"name": "X-Credential", "has_value": True}]
    assert used(client, llm) == (GOOD["base_url"], "") and llm.config.extra_headers == (("X-Credential", "credential-1"),)


def overwrite(repo, **change):
    """저장된 문서를 DB 에서 직접 바꾼다. 값이 ... 이면 그 항목을 지운다."""
    stored = {**json.loads(repo.get_setting("ai_config")), **change}
    repo.set_setting("ai_config", json.dumps({name: value for name, value in stored.items() if value is not ...}), "2026-01-01T00:00:00Z")


def test_correcting_an_old_full_address_keeps_the_key(client, repo, llm):
    """예전에는 전체 경로도 저장됐고 추가 헤더가 없었다. 같은 서버이므로 경로만 고치면 키를 다시 묻지 않는다."""
    configure(client)
    overwrite(repo, base_url="https://llm.corp.example/v1/chat/completions", extra_headers=..., auth_header=...)
    refused = client.post("/v1/reports", headers=AD)
    assert refused.status_code == 409 and "/chat/completions 앞까지만" in refused.json()["detail"]
    configure(client, api_key=None)
    assert used(client, llm) == (GOOD["base_url"], KEY)


@pytest.mark.parametrize("change,reason", [
    ({"base_url": "https://evil.example.net/v1"}, "SWINV_AI_ENDPOINT_ALLOWLIST"), ({"base_url": "http://169.254.169.254/v1"}, "메타데이터"),
    ({"api_key_enc": "enc:v1:broken"}, "다시 입력"), ({"extra_headers": [{"name": "X-A", "value_enc": "enc:v1:broken"}]}, "다시 입력"),
], ids=str)
def test_a_setting_that_can_no_longer_be_used_is_explained_without_calling(client, repo, llm, change, reason):
    configure(client)
    overwrite(repo, **change)
    refused = client.post("/v1/reports", headers=AD)
    assert refused.status_code == 409 and "저장된 AI 설정" in refused.json()["detail"] and reason in refused.json()["detail"]
    assert client.post("/v1/settings/ai/test", headers=AD).json() == {"ok": False, "error": refused.json()["detail"]}
    assert llm.calls == []


@pytest.mark.parametrize("change", [
    {"base_url": None}, {"model": ""}, {"timeout": "soon"}, {"max_tokens": 1}, {"trust_zone": "dmz"}, {"api_key_enc": 5}, {"extra_headers": None}, {"extra_headers": ["x"]},
    {"extra_headers": [{"name": "X-A"}]}, "not json", "[1]", "null",
], ids=str)
def test_a_damaged_setting_counts_as_not_configured_and_can_be_saved_again(client, repo, llm, change):
    configure(client)
    if isinstance(change, dict):
        overwrite(repo, **change)
    else:
        repo.set_setting("ai_config", change, "2026-01-01T00:00:00Z")
    assert client.get("/v1/settings/ai", headers=AD).json()["configured"] is False
    refused = client.post("/v1/reports", headers=AD)
    assert refused.status_code == 409 and "설정되지 않았습니다" in refused.json()["detail"]
    configure(client)
    assert used(client, llm) == (GOOD["base_url"], KEY)


# --- 환경변수의 키 ----------------------------------------------------------

def test_the_environment_key_is_used_only_for_the_official_api(env_client, llm):
    assert env_client.get("/v1/settings/ai", headers=AD).json()["has_api_key"] is False
    saved = configure(env_client, **KEYLESS)
    assert (saved["has_api_key"], saved["api_key_source"]) == (False, None)
    assert used(env_client, llm) == (GOOD["base_url"], "")

    saved = configure(env_client, **OFFICIAL, **KEYLESS)
    assert (saved["has_api_key"], saved["api_key_source"]) == (True, "env")
    assert used(env_client, llm) == (OFFICIAL["base_url"], "sk-from-env")


def test_a_stored_key_wins_over_the_environment_key(env_client, llm):
    assert configure(env_client, **OFFICIAL)["api_key_source"] == "settings"
    assert used(env_client, llm)[1] == KEY


def test_another_external_service_needs_its_own_key_even_with_an_environment_key(env_client, llm):
    configure(env_client, trust_zone="external", **KEYLESS)
    refused = env_client.post("/v1/settings/ai/test", headers=AD).json()
    assert refused["ok"] is False and "API 키" in refused["error"] and "OPENAI_API_KEY" in refused["error"]
    assert llm.calls == []


def test_an_authorization_header_conflicts_only_with_a_key_that_would_be_sent(env_client, llm):
    header = {"extra_headers": [{"name": "Authorization", "value": "Basic abc"}], "auth_header": "Authorization", **KEYLESS}
    assert "OPENAI_API_KEY" in rejected(env_client, **OFFICIAL, **header)
    configure(env_client, **header)
    assert used(env_client, llm)[1] == "" and llm.config.extra_headers == (("Authorization", "Basic abc"),)


def test_an_environment_key_added_later_does_not_replace_the_authorization_header(repo, clock, llm):
    box = SecretBox(Fernet.generate_key())
    configure(make_client(repo, clock, llm, box), **OFFICIAL, **KEYLESS, extra_headers=[{"name": "Authorization", "value": "Basic abc"}], auth_header="Authorization")
    restarted = make_client(repo, clock, llm, box, env={"OPENAI_API_KEY": "sk-from-env"})
    refused = restarted.post("/v1/reports", headers=AD)
    assert refused.status_code == 409 and "OPENAI_API_KEY" in refused.json()["detail"] and "Authorization" in refused.json()["detail"]
    assert llm.calls == []


@pytest.mark.parametrize("blank", ["", " \t"])
def test_a_blank_auth_header_does_not_count_as_a_credential(client, llm, blank):
    configure(client, trust_zone="external", **KEYLESS, extra_headers=[{"name": "X-Credential", "value": blank}], auth_header="X-Credential")
    refused = client.post("/v1/settings/ai/test", headers=AD).json()
    assert refused["ok"] is False and "사용자 인증 헤더" in refused["error"]
    assert llm.calls == []


@pytest.mark.parametrize("value", ["sk-한글", "sk-a b"])
def test_an_unusable_environment_key_is_explained(repo, clock, llm, value):
    client = make_client(repo, clock, llm, SecretBox(Fernet.generate_key()), env={"OPENAI_API_KEY": value})
    configure(client, **OFFICIAL, **KEYLESS)
    refused = client.post("/v1/settings/ai/test", headers=AD).json()
    assert refused["ok"] is False and "API 키" in refused["error"] and value not in refused["error"]
    assert llm.calls == []
