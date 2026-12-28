import os
import stat

import pytest
from cryptography.fernet import Fernet

from swinventory.server.secrets import SecretBox, SecretError


def test_roundtrip_and_prefix():
    box = SecretBox(Fernet.generate_key())
    token = box.encrypt("sk-secret-value")
    assert token.startswith("enc:v1:") and "sk-secret-value" not in token
    assert box.decrypt(token) == "sk-secret-value"


def test_encrypt_is_idempotent_and_plaintext_passes_through_decrypt():
    box = SecretBox(Fernet.generate_key())
    token = box.encrypt("x")
    assert box.encrypt(token) == token
    assert box.decrypt("not-encrypted") == "not-encrypted"


def test_encrypt_literal_always_encrypts_an_enc_prefix_value():
    box = SecretBox(Fernet.generate_key())
    plaintext = "enc:v1:user-input-is-not-ciphertext"
    token = box.encrypt_literal(plaintext)
    assert token.startswith("enc:v1:") and token != plaintext and plaintext not in token
    assert box.decrypt(token) == plaintext


def test_wrong_key_and_tampering_fail_closed():
    token = SecretBox(Fernet.generate_key()).encrypt("x")
    with pytest.raises(SecretError):
        SecretBox(Fernet.generate_key()).decrypt(token)
    box = SecretBox(Fernet.generate_key())
    t = box.encrypt("x")
    with pytest.raises(SecretError):
        box.decrypt(t[:-4] + ("AAAA" if not t.endswith("AAAA") else "BBBB"))


def test_invalid_key_message_is_actionable_and_does_not_echo_key():
    with pytest.raises(SecretError, match="Fernet") as ei:
        SecretBox("definitely-not-a-fernet-key")
    assert "definitely-not-a-fernet-key" not in str(ei.value)


def test_from_env_prefers_env_key(tmp_path):
    key = Fernet.generate_key().decode()
    box = SecretBox.from_env({"SWINV_SECRET_KEY": key, "SWINV_SECRET_FILE": str(tmp_path / "k")})
    assert SecretBox(key).decrypt(box.encrypt("v")) == "v"
    assert not (tmp_path / "k").exists()


def test_from_env_generates_private_key_file_once_and_reuses_it(tmp_path):
    path = tmp_path / "sub" / "secret.key"
    a = SecretBox.from_env({"SWINV_SECRET_FILE": str(path)})
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    token = a.encrypt("v")
    b = SecretBox.from_env({"SWINV_SECRET_FILE": str(path)})  # 재기동 후에도 복호화 가능해야 한다
    assert b.decrypt(token) == "v"
    assert [p.name for p in path.parent.iterdir()] == ["secret.key"], "만들다 남은 파일이 있다"


def test_key_file_defaults_to_the_home_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    SecretBox.from_env({})
    assert (tmp_path / ".swinventory" / "secret.key").exists()


def test_servers_creating_the_key_file_at_the_same_time_share_one_key(tmp_path, monkeypatch):
    """한 서버가 키 파일을 만드는 도중에 다른 서버가 떠도, 덜 쓴 파일을 읽거나 서로 다른 키를 쓰지 않는다."""
    env = {"SWINV_SECRET_FILE": str(tmp_path / "secret.key")}
    generate, second = Fernet.generate_key, []

    def interrupted():
        if not second:
            second.append(None)
            second[0] = SecretBox.from_env(env)
        return generate()

    monkeypatch.setattr(Fernet, "generate_key", interrupted)
    first = SecretBox.from_env(env)
    assert first.decrypt(second[0].encrypt("v")) == "v"
    assert SecretBox.from_env(env).decrypt(first.encrypt("v")) == "v"


@pytest.mark.parametrize("content", [b"", b"not a key\n"])
def test_broken_key_file_is_reported_by_its_path_without_its_content(tmp_path, content):
    path = tmp_path / "secret.key"
    path.write_bytes(content)
    with pytest.raises(SecretError) as caught:
        SecretBox.from_env({"SWINV_SECRET_FILE": str(path)})
    assert str(path) in str(caught.value) and "not a key" not in str(caught.value)
    assert "지우지" in str(caught.value) and "DB 가 비어" in str(caught.value), "글자 하나가 깨진 키일 수 있다. 지우면 DB 의 자료를 영영 읽지 못한다"
    assert path.read_bytes() == content, "읽지 못한 키 파일을 새 키로 덮어쓰면 저장된 비밀을 영영 잃는다"


def test_key_file_that_cannot_be_created_names_the_alternative(tmp_path):
    (tmp_path / "file").write_text("폴더가 아니다")
    with pytest.raises(SecretError, match="SWINV_SECRET_KEY"):
        SecretBox.from_env({"SWINV_SECRET_FILE": str(tmp_path / "file" / "secret.key")})
