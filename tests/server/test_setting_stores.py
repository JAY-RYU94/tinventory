"""관리자가 고쳐 DB 에 저장하는 설정. 둘이 함께 고쳐도 먼저 저장한 것이 말없이 사라지지 않는다."""
import json

import pytest
from cryptography.fernet import Fernet

from swinventory.server.rotation import SecretRotation
from swinventory.server.secrets import SecretBox
from tests.server.ai import AD, GOOD, FakeLlm, make_client

AI = "/v1/settings/ai"
EDITS = {  # DB 의 열쇠: (경로, 먼저 저장하는 관리자의 본문, 늦게 저장하는 관리자의 본문)
    "kernel_policy": ("/v1/settings/kernel-policy", {"rules": [{"os": "rhel:9", "min_kernel": "5.14.0-427"}]}, {"rules": [{"os": "debian", "min_kernel": "6.1"}]}),
    "network_ip_ranges": ("/v1/network/ip-ranges", {"rules": [{"cidr": "10.20.0.0/16", "label": "본사"}]}, {"rules": [{"cidr": "10.30.0.0/16", "label": "지사"}]}),
    "ai_config": (AI, {**GOOD, "model": "first-model"}, {**GOOD, "model": "late-model"}),
}
every_setting = pytest.mark.parametrize("key, path, first, late", [(key, *edit) for key, edit in EDITS.items()], ids=EDITS)


@pytest.fixture
def client(repo, clock):
    return make_client(repo, clock, FakeLlm(), SecretBox(Fernet.generate_key()))


def _read(client, path):
    return client.get(path, headers=AD).json()


def _save(client, path, body, **revision):
    return client.put(path, headers=AD, json={**body, **revision})


def _saves_recorded(client):
    return sum(entry["action"].startswith("settings.") for entry in client.get("/v1/audit", headers=AD).json()["items"])


def _refused(response):
    return response.status_code == 409 and response.json()["code"] == "setting_changed" and "다른 관리자" in response.json()["detail"]


@every_setting
def test_a_change_saved_after_the_screen_was_opened_is_not_overwritten(client, key, path, first, late):
    opened = _read(client, path)["revision"]
    saved = _save(client, path, first, expected_revision=opened)
    assert saved.status_code == 200, saved.text
    assert _refused(_save(client, path, late, expected_revision=opened))
    assert _read(client, path) == saved.json() and _saves_recorded(client) == 1

    again = _save(client, path, late, expected_revision=saved.json()["revision"])
    assert again.status_code == 200 and _read(client, path) == again.json() != saved.json()


@every_setting
def test_a_save_that_lands_between_reading_and_writing_is_not_overwritten(client, repo, monkeypatch, key, path, first, late):
    """둘 다 같은 값을 읽고 거의 함께 저장한다. revision 을 적지 않은 요청도 먼저 저장된 것을 모르고 지우지 않는다."""
    for theirs, mine in ((first, late), (late, first)):  # 처음 저장할 때와 고쳐 저장할 때
        before = repo.get_setting(key)
        saved = _save(client, path, theirs)
        assert saved.status_code == 200, saved.text
        with monkeypatch.context() as patch:
            patch.setattr(repo, "get_setting", lambda _: before)
            assert _refused(_save(client, path, mine))
        assert _read(client, path) == saved.json()


@every_setting
def test_sending_a_save_again_after_its_answer_was_lost_is_not_someone_elses_change(client, key, path, first, late):
    first, late = ({name: value for name, value in body.items() if name != "api_key"} for body in (first, late))
    opened = _save(client, path, first).json()["revision"]
    saved, again = (_save(client, path, late, expected_revision=opened) for _ in range(2))
    assert (saved.status_code, again.status_code) == (200, 200) and again.json() == saved.json() == _read(client, path)
    assert _saves_recorded(client) == 2


def test_what_no_longer_fits_the_saved_connection_is_told_as_a_conflict(client):
    """그사이 다른 서버로 바뀌었다. 그 서버의 비밀값을 이 주소에 쓸 수 없다는 말만 들으면, 바뀐 줄 모르고 키를 다시 넣는다."""
    opened = _save(client, AI, GOOD).json()["revision"]
    assert _save(client, AI, {**GOOD, "base_url": "https://llm.corp.example:8443/v1"}).status_code == 200
    assert _refused(_save(client, AI, {name: value for name, value in GOOD.items() if name != "api_key"}, expected_revision=opened))


@every_setting
def test_automation_may_replace_a_setting_without_reading_it_first(client, key, path, first, late):
    assert [_save(client, path, body).status_code for body in (first, late, late)] == [200, 200, 200]


def test_an_encryption_key_rotated_while_saving_does_not_come_back(repo, clock, monkeypatch):
    """바꾸지 않은 비밀값은 읽은 암호문을 그대로 다시 쓴다. 그사이에 새 키로 바꾼 것을 덮으면 이전 키를 지운 뒤 읽지 못한다."""
    old, new = Fernet.generate_key(), Fernet.generate_key()
    client = make_client(repo, clock, FakeLlm(), SecretBox(old))
    assert _save(client, AI, GOOD).status_code == 200
    before = repo.get_setting("ai_config")
    assert SecretRotation(repo, clock, SecretBox(new, (old,))).run().reencrypted == 1
    with monkeypatch.context() as patch:
        patch.setattr(repo, "get_setting", lambda _: before)
        assert _refused(_save(client, AI, {name: value for name, value in GOOD.items() if name != "api_key"}))
    assert SecretBox(new).decrypt(json.loads(repo.get_setting("ai_config"))["api_key_enc"]) == GOOD["api_key"]
