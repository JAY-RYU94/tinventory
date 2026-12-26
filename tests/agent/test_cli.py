import contextlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from http import client as http_client
from pathlib import Path

import pytest

import swinventory
from swinventory.agent.cli import main
from swinventory.agent.collectors.debian import DPKG_KERNEL_CMD, DPKG_LIST_CMD
from swinventory.agent.runtime.command import CommandResult
from swinventory.agent.collectors.linux_network import IP_ADDR_CMD
from swinventory.agent.transport.spool import SqliteSpool
from tests.fakes import IP_JSON_SIMPLE, PROC_NET_FILES, FakeCommandRunner, FakeDirectoryScanner, FakeFileReader, FakeHttpClient


def debian_env():
    fs = FakeFileReader({
        "/etc/os-release": 'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04"\n',
        "/etc/machine-id": "mid-1\n", **PROC_NET_FILES,
    })
    runner = FakeCommandRunner({
        ("uname", "-r"): CommandResult(0, "5.15.0-91-generic\n"),
        ("uname", "-v"): CommandResult(0, "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023\n"),
        DPKG_LIST_CMD: CommandResult(0, "bash\t5.1\tamd64\tii \tbash\t5.1\t\n"),
        DPKG_KERNEL_CMD: CommandResult(0, "linux-image-5.15.0-91-generic\t5.15.0-91.101\tii \n"),
        IP_ADDR_CMD: CommandResult(0, IP_JSON_SIMPLE),
    })
    scanner = FakeDirectoryScanner({"/srv/shop/requirements.txt": "django==4.2.1\n"})
    return dict(fs=fs, runner=runner, scanner=scanner, system="Linux", env={})


def write_config(tmp_path, **kw):
    p = tmp_path / "agent.json"
    p.write_text(json.dumps(kw))
    return str(p)


def test_print_outputs_snapshot_json_without_sending(capsys):
    assert main(["print"], **debian_env()) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["host_id"] == "mid-1"
    assert data["collected"] == ["os", "kernel", "software.dpkg", "software.project_dependencies", "network.interfaces",
                                 "network.ports", "hardware"]
    assert data["errors"] == data["warnings"] == {} and data["truncated"] == [] and data["disabled"] == ["containers"]
    assert data["interfaces"][0]["addresses"] == ["10.0.0.5/24"] and data["ports"] == [{"proto": "tcp", "port": 22, "bind": "0.0.0.0"}]
    assert [p["name"] for p in data["packages"]] == ["bash", "django"]


def test_partial_collection_is_logged_and_still_succeeds(capsys, caplog):
    env = debian_env()
    env["scanner"] = FakeDirectoryScanner({"/srv/shop/requirements.txt": "django==4.2.1\n"}, unreadable=["/srv/private"])
    assert main(["print"], **env) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["warnings"] == {"software.project_dependencies": "읽지 못한 폴더 1개"}
    assert "software.project_dependencies: 읽지 못한 폴더 1개" in caplog.text


def test_collect_to_json_dir(tmp_path):
    out = tmp_path / "out"
    assert main(["collect", "--json-dir", str(out)], **debian_env()) == 0
    files = list(out.iterdir())
    assert len(files) == 1 and json.loads(files[0].read_text())["hostname"]


def test_collect_over_https_with_token_file_and_spool(tmp_path):
    tok = tmp_path / "token"
    tok.write_text("tok-123\n")
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token_file=str(tok),
                       spool_path=str(tmp_path / "spool.db"))
    http = FakeHttpClient(200)
    assert main(["collect", "--config", cfg], http=http, **debian_env()) == 0
    (sent,) = http.requests
    assert (sent.method, sent.url) == ("POST", "https://inv.example.com/v1/ingest")
    assert sent.headers["Authorization"] == "Bearer tok-123"
    assert sent.json()["host_id"] == "mid-1"


def test_server_down_spools_and_exits_zero_then_flush_delivers(tmp_path, caplog):
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t",
                       spool_path=str(tmp_path / "spool.db"))
    assert main(["collect", "--config", cfg], http=FakeHttpClient(503), **debian_env()) == 0
    assert "스풀에 보관: 서버에서 오류가 났습니다 (HTTP 503" in caplog.text
    good = FakeHttpClient(200)
    assert main(["flush", "--config", cfg], http=good, **debian_env()) == 0
    assert len(good.requests) == 1


def corrupt(path):
    path.write_bytes(b"not a database" * 100)


def occupied(path):
    path.mkdir()


@pytest.mark.parametrize("breaks", [corrupt, occupied])
def test_a_broken_spool_does_not_stop_delivery(tmp_path, breaks):
    breaks(tmp_path / "spool.db")
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t", spool_path=str(tmp_path / "spool.db"))
    http = FakeHttpClient(200)
    assert main(["collect", "--config", cfg], http=http, **debian_env()) == 0
    assert [r.json()["host_id"] for r in http.requests] == ["mid-1"]


def test_only_a_snapshot_neither_sent_nor_kept_is_a_failure(tmp_path, caplog):
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t", spool_path=str(tmp_path / "spool.db"))
    occupied(tmp_path / "spool.db")
    assert main(["collect", "--config", cfg], http=FakeHttpClient(503), **debian_env()) == 1
    assert "보내지도 보관하지도 못했습니다" in caplog.text
    (tmp_path / "spool.db").rmdir()
    corrupt(tmp_path / "spool.db")
    assert main(["collect", "--config", cfg], http=FakeHttpClient(503), **debian_env()) == 0  # 새로 만든 보관함에 넣었다
    assert main(["flush", "--config", cfg], http=FakeHttpClient(200), **debian_env()) == 0


@pytest.fixture
def full_disk(tmp_path):
    """실제로 가득 찬 디스크. 마운트할 권한이 없으면 건너뛴다."""
    disk = tmp_path / "disk"
    disk.mkdir()
    try:
        subprocess.run(["mount", "-t", "tmpfs", "-o", "size=64k", "swinv-test", str(disk)], check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("tmpfs 를 마운트할 수 없다")
    try:
        yield disk
    finally:
        subprocess.run(["umount", str(disk)], check=True)


def fill(disk):
    with contextlib.suppress(OSError), open(disk / "filler", "ab", buffering=0) as f:
        while True:
            f.write(b"x" * 512)


@pytest.mark.parametrize("already_used", [False, True])
def test_a_full_disk_does_not_stop_delivery(tmp_path, full_disk, already_used):
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t", spool_path=str(full_disk / "spool.db"))
    if already_used:
        assert main(["collect", "--config", cfg], http=FakeHttpClient(503), **debian_env()) == 0
    fill(full_disk)
    http = FakeHttpClient(200)
    assert main(["collect", "--config", cfg], http=http, **debian_env()) == 0
    sent = [r.json()["collected_at"] for r in http.requests]
    assert sent and sent == sorted(sent)
    assert main(["collect", "--config", cfg], http=FakeHttpClient(503), **debian_env()) == 1


def test_one_snapshot_the_server_cannot_process_does_not_block_the_rest(tmp_path):
    class Server(FakeHttpClient):
        def request(self, method, url, headers, body=None, timeout=30.0):
            poisonous = json.loads(body)["collected_at"].startswith("2026-12-24T00")
            self.answers = [500 if poisonous else 200]
            return super().request(method, url, headers, body, timeout)

    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t", spool_path=str(tmp_path / "spool.db"))
    server = Server(200)
    for hour in range(4):
        assert main(["collect", "--config", cfg], http=server, clock=lambda: datetime(2026, 12, 24, hour, tzinfo=timezone.utc), **debian_env()) == 0
    delivered = [r.json()["collected_at"][11:13] for r in server.requests if not r.json()["collected_at"].startswith("2026-12-24T00")]
    spool = SqliteSpool(tmp_path / "spool.db")
    assert delivered == ["01", "02", "03"] and (spool.count(), spool.rejected_count()) == (0, 1)


def test_flush_exit_code_when_still_failing(tmp_path):
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t",
                       spool_path=str(tmp_path / "spool.db"))
    main(["collect", "--config", cfg], http=FakeHttpClient(503), **debian_env())
    assert main(["flush", "--config", cfg], http=FakeHttpClient(503), **debian_env()) == 5
    (tmp_path / "spool.db").unlink()
    occupied(tmp_path / "spool.db")
    assert main(["flush", "--config", cfg], http=FakeHttpClient(200), **debian_env()) == 5


@pytest.mark.parametrize("status", [401, 403])
def test_a_refused_token_exits_6_and_keeps_the_snapshot(tmp_path, caplog, status):
    """0 으로 끝나면 토큰이 회수된 서버가 이틀 뒤 "수집 끊김"이 될 때까지 정상으로 보인다."""
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t", spool_path=str(tmp_path / "spool.db"))
    refusing = FakeHttpClient(status)
    assert main(["collect", "--config", cfg], http=refusing, **debian_env()) == 6
    assert "서버가 수집 토큰을 거부했습니다. 등록을 다시 하세요" in caplog.text and "API 토큰 화면" in caplog.text
    assert main(["collect", "--config", cfg], http=refusing, **debian_env()) == 6
    assert main(["flush", "--config", cfg], http=refusing, **debian_env()) == 6
    assert main(["run", "--max-runs", "2", "--config", cfg], http=refusing, sleep=lambda _: None, **debian_env()) == 6
    accepting = FakeHttpClient(200)
    assert main(["collect", "--config", cfg], http=accepting, **debian_env()) == 0
    assert len(accepting.requests) == 5 and SqliteSpool(tmp_path / "spool.db").count() == 0


def test_a_refused_token_is_reported_even_if_the_snapshot_cannot_be_kept(tmp_path):
    occupied(tmp_path / "spool.db")
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t", spool_path=str(tmp_path / "spool.db"))
    assert main(["collect", "--config", cfg], http=FakeHttpClient(401), **debian_env()) == 6


def test_require_delivery_tells_kept_from_sent(tmp_path):
    """설치 스크립트가 첫 수집이 서버에 닿았는지 로그 문구가 아니라 종료 코드로 안다."""
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t", spool_path=str(tmp_path / "spool.db"))
    collect = ["collect", "--require-delivery", "--config", cfg]
    assert main(collect, http=FakeHttpClient(503), **debian_env()) == 5
    assert main(collect, http=FakeHttpClient(ConnectionRefusedError()), **debian_env()) == 5
    assert main(collect, http=FakeHttpClient(401), **debian_env()) == 6
    delivered = FakeHttpClient(200)
    assert main(collect, http=delivered, **debian_env()) == 0 and len(delivered.requests) == 4
    assert main(["collect", "--require-delivery", "--json-dir", str(tmp_path / "out")], **debian_env()) == 0


def test_help_lists_every_exit_code(capsys):
    with pytest.raises(SystemExit) as done:
        main(["--help"])
    listed = [line.split()[0] for line in capsys.readouterr().out.split("종료 코드")[1].splitlines() if line.strip()[:1].isdigit()]
    assert done.value.code == 0 and listed == list("0123456")


def test_permanent_rejection_exits_4(tmp_path):
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t",
                       spool_path=str(tmp_path / "spool.db"))
    assert main(["collect", "--config", cfg], http=FakeHttpClient(422), **debian_env()) == 4


def test_config_errors_exit_2(tmp_path, capsys):
    assert main(["collect"], **debian_env()) == 2                              # 목적지 없음
    cfg = write_config(tmp_path, server_url="http://inv.example.com", token="t")
    assert main(["collect", "--config", cfg], **debian_env()) == 2             # 평문 http 거부
    cfg = write_config(tmp_path, server_url="https://inv.example.com")
    assert main(["collect", "--config", cfg], **debian_env()) == 2             # 토큰 없음


def test_token_file_with_two_lines_is_reported_without_the_tokens(tmp_path, caplog, capsys):
    token_file = tmp_path / "token"
    token_file.write_text("NEW-SECRET\nOLD-SECRET\n")
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token_file=str(token_file), spool_path=str(tmp_path / "spool.db"))
    http = FakeHttpClient(200)
    for command in ("collect", "flush", "run"):
        assert main([command, "--config", cfg], http=http, **debian_env()) == 2
    assert http.requests == [] and str(token_file) in caplog.text and "여러 줄" in caplog.text
    assert "SECRET" not in caplog.text + "".join(capsys.readouterr())


def test_a_token_never_reaches_stderr(tmp_path):
    """어떤 경로로 로그에 들어가든 표준 오류로 나가기 직전에 가린다. 여기서는 보관함을 열지 못한 오류의 경로에 들어 있다."""
    (tmp_path / "file").touch()
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="secret-token", spool_path=str(tmp_path / "file" / "secret-token" / "spool.db"))
    done = subprocess.run([sys.executable, "-m", "swinventory.agent.cli", "flush", "--config", cfg], capture_output=True, text=True, timeout=60,
                          env={**os.environ, "PYTHONPATH": str(Path(swinventory.__file__).parents[1])})
    assert done.returncode != 0 and f"{tmp_path / 'file'}/***" in done.stderr
    assert "secret-token" not in done.stdout + done.stderr


def test_json_dir_on_the_command_line_wins_over_the_configured_server(tmp_path, caplog):
    """운영 설정을 그대로 두고 결과만 파일로 보려는 사람이 운영 서버로 보내지 않는다. 토큰도 필요 없다."""
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token_file="/no/such/token", spool_path=str(tmp_path / "spool.db"))
    http, out = FakeHttpClient(200), tmp_path / "out"
    caplog.set_level("INFO")
    assert main(["collect", "--config", cfg, "--json-dir", str(out)], http=http, **debian_env()) == 0
    assert http.requests == [] and len(list(out.iterdir())) == 1
    assert "스냅샷 파일로 저장" in caplog.text and "전송" not in caplog.text
    assert main(["collect", "--config", cfg, "--json-dir", str(out), "--server-url", "https://b"], http=http, **debian_env()) == 2
    assert http.requests == [] and not (tmp_path / "spool.db").exists()


@pytest.mark.parametrize("option", ["--config", "--server-url", "--json-dir", "--spool-path"])
@pytest.mark.parametrize("empty", ["", " "])
def test_an_empty_option_is_an_error(tmp_path, capsys, option, empty):
    """비어 있는 셸 변수다. 정하지 않은 것으로 읽으면 --json-dir 를 주고도 설정에 있는 운영 서버로 보낸다."""
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t")
    http = FakeHttpClient(200)
    with pytest.raises(SystemExit) as done:
        main(["collect", "--config", cfg, option, empty], http=http, **{**debian_env(), "env": {"XDG_STATE_HOME": str(tmp_path)}})
    assert done.value.code == 2 and option in capsys.readouterr().err and http.requests == []


def test_print_works_without_a_token(tmp_path, capsys):
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token_file="/no/such/token")
    assert main(["print", "--config", cfg], **debian_env()) == 0
    assert json.loads(capsys.readouterr().out)["host_id"] == "mid-1"


def test_json_that_cannot_be_written_is_a_failure(tmp_path, caplog):
    (tmp_path / "file").touch()
    assert main(["collect", "--json-dir", str(tmp_path / "file")], **debian_env()) == 1
    assert "파일로 쓰지 못했습니다" in caplog.text


def test_unreadable_certificate_names_the_settings(tmp_path, caplog):
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t", ca_file="/no/such/ca.pem", spool_path=str(tmp_path / "spool.db"))
    assert main(["collect", "--config", cfg], **debian_env()) == 2
    assert "ca_file" in caplog.text and not (tmp_path / "spool.db").exists()


def test_unsupported_platform_exits_3():
    env = debian_env()
    env["fs"] = FakeFileReader({"/etc/os-release": "ID=arch\n"})
    assert main(["print"], **env) == 3


def test_run_loop_sleeps_between_iterations(tmp_path):
    sleeps = []
    out = tmp_path / "out"
    rc = main(["run", "--interval", "600", "--max-runs", "3", "--json-dir", str(out)],
              sleep=sleeps.append, **debian_env())
    assert rc == 0 and sleeps == [600, 600] and len(list(out.iterdir())) == 3


@pytest.mark.parametrize("interval", ["0", "-5", "604801", "nan", "inf", "soon"])
def test_run_loop_refuses_an_interval_it_cannot_wait_for(tmp_path, capsys, interval):
    with pytest.raises(SystemExit) as done:
        main(["run", "--interval", interval, "--max-runs", "1", "--json-dir", str(tmp_path / "out")], **debian_env())
    assert done.value.code == 2 and "--interval: 1 이상 604800" in capsys.readouterr().err and not (tmp_path / "out").exists()


def test_run_loop_survives_a_failing_iteration(tmp_path):
    env = debian_env()
    env["fs"].files.pop("/etc/machine-id")  # host_id 실패 → 이번 회차만 실패
    sleeps = []
    rc = main(["run", "--interval", "5", "--max-runs", "2", "--json-dir", str(tmp_path / "o")],
              sleep=sleeps.append, **env)
    assert rc == 1 and sleeps == [5]


def test_run_loop_reports_a_wrong_setting_at_once_but_waits_for_one_that_broke_later(tmp_path):
    token_file, sleeps = tmp_path / "token", []
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token_file=str(token_file), spool_path=str(tmp_path / "spool.db"))
    http = FakeHttpClient(200)
    run = ["run", "--interval", "5", "--max-runs", "3", "--config", cfg]
    assert main(run, http=http, sleep=sleeps.append, **debian_env()) == 2 and sleeps == http.requests == []

    contents = iter(["", "new-token"])
    token_file.write_text("old-token")
    assert main(run, http=http, sleep=lambda _: token_file.write_text(next(contents)), **debian_env()) == 2
    assert [r.headers["Authorization"] for r in http.requests] == ["Bearer old-token", "Bearer new-token"]


def test_run_loop_survives_any_exception(tmp_path, caplog):
    cfg = write_config(tmp_path, server_url="https://inv.example.com", token="t", spool_path=str(tmp_path / "spool.db"))
    http = FakeHttpClient(ZeroDivisionError("bug"), http_client.IncompleteRead(b"{"), 200)
    sleeps = []
    assert main(["run", "--interval", "5", "--max-runs", "3", "--config", cfg], http=http, sleep=sleeps.append, **debian_env()) == 1
    assert sleeps == [5, 5] and "ZeroDivisionError: bug" in caplog.text
    assert len(http.requests) == 4 and http.requests[2].json() == http.requests[1].json()  # 끊긴 회차의 스냅샷을 먼저 다시 보낸다
