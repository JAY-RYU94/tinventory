"""scripts/fake_openai.py 는 데모와 종단 검증에서 실제 모델을 대신한다. 서버가 보내는 입력을 읽지 못하면 그 검증은 뜻을 잃는다."""
import importlib.util
import threading
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from swinventory.server.ai.prompt import SAMPLE_FACTS, build_messages
from swinventory.server.app import ApiSettings, create_app
from swinventory.server.secrets import SecretBox
from tests.server.conftest import make_snapshot, port

ADMIN = {"Authorization": "Bearer adm"}


@pytest.fixture(scope="module")
def script():
    path = Path(__file__).resolve().parents[2] / "scripts" / "fake_openai.py"
    spec = importlib.util.spec_from_file_location("fake_openai", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def fake(script):
    server = script.FakeOpenAI(("127.0.0.1", 0), expect_key="sk-fake-secret", expect_header="X-Gateway=gateway-secret")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def test_the_report_is_written_from_what_the_server_sends(repo, clock, fake, capsys):
    settings = ApiSettings(ingest_tokens=("ing",), admin_tokens=("adm",), ai_endpoint_allowlist=("127.0.0.1",))
    client = TestClient(create_app(repo, settings, clock=clock, secret_box=SecretBox(Fernet.generate_key())))
    for name in ("web01", "web02"):
        snapshot = make_snapshot(host_id=name, hostname=name, ports=[port("tcp", 6379)]).to_dict()
        assert client.post("/v1/ingest", json=snapshot, headers={"Authorization": "Bearer ing"}).status_code == 200
    policy = {"rules": [{"os": "debian", "min_kernel": "99.0"}]}
    assert client.put("/v1/settings/kernel-policy", json=policy, headers=ADMIN).status_code == 200
    connection = {"base_url": f"http://127.0.0.1:{fake.server_port}/v1", "model": "fake-model", "trust_zone": "internal", "api_key": "sk-fake-secret",
                  "extra_headers": [{"name": "X-Gateway", "value": "gateway-secret"}], "auth_header": "X-Gateway"}
    assert client.put("/v1/settings/ai", json=connection, headers=ADMIN).status_code == 200

    test = client.post("/v1/settings/ai/test", headers=ADMIN).json()
    assert test["ok"] is True and test["warning"] is None
    report = client.post("/v1/reports", headers=ADMIN)

    assert report.status_code == 200, report.text
    assert report.json()["markdown"].startswith("## 1. 핵심 요약\n")
    for expected in ("## 2. 조치 권고", "최소 커널 버전 미달", "- 규모: 2 호스트", "- 대상: `web01`, `web02`\n", "- 대상: `tcp/6379`\n", "- 근거: ", "- 권고 조치: "):
        assert expected in report.json()["markdown"]
    log = capsys.readouterr().out
    assert log.count("key_ok=True custom_header_ok=True") == 2 and "secret" not in log


def test_a_list_that_was_cut_is_called_a_part(script):
    report = script.write_report(build_messages(SAMPLE_FACTS)[1])
    assert "- 규모: 30 호스트\n" in report and "`example-host-20` 등 전체 30 가운데 일부\n" in report
