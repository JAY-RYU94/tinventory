"""deploy/windows/install.ps1 을 Linux 의 PowerShell(pwsh) 컨테이너에서 실제로 실행한다.

docker 와 로컬 이미지 swinv-pwsh 가 있을 때만 실행된다(없으면 건너뜀). 만들기: make pwsh-image
(MCR 의 PowerShell 이미지는 amd64 위주라 Apple Silicon 에서 에뮬레이션으로 세그폴트가 난다 — 네이티브 .NET SDK 위에 PowerShell 도구를 설치한 이미지를 쓴다.)
내려받기와 해시 확인(-DownloadOnly)은 원본 그대로, 설치·갱신·제거는 Windows 보안 API 를 쓰는 함수 네 개만 바꿔(tests/tools/install_ps1_steps.ps1) 실행한다.
작업 스케줄러는 흉내 낸 것이다. 실행 시각을 틀리게 돌려주는 Get-ScheduledTaskInfo 의 결함까지 그대로 흉내 낸다.
실제 ACL·예약 작업·Windows PowerShell 5.1 은 scripts/e2e_windows_install.ps1 이 Windows 에서 확인한다.
"""
import hashlib
import json
import re
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

IMAGE = "swinv-pwsh:latest"
ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "deploy" / "windows"

# 진짜 에이전트 대신 받은 것을 적고 정해 둔 대로 답한다. 동작은 준비 명령이 /t/enroll.sh·/t/collect.sh 로 바꾼다
AGENT = """#!/bin/sh
# 버전 {version}
case "$1" in
enroll)
  {{ echo "argv: $*"; echo "stdin: $(cat)"; env | grep '^SWINV_' | sort; echo "config: $(cat "$4")"
    ca=$(sed -n 's/.*"ca_file": *"\\(.*\\)".*/\\1/p' "$4"); [ ! -f "$ca" ] || echo "ca: $(cat "$ca")"; }} >> /t/agent.calls
  [ ! -f /t/enroll.sh ] || . /t/enroll.sh
  echo host-token-0001 ;;
collect)
  echo "argv: $*" >> /t/agent.calls
  [ ! -f /t/collect.sh ] || . /t/collect.sh ;;
esac
"""
V1, V2 = (AGENT.format(version=n) for n in (1, 2))
PAYLOAD = V2.encode()
GOOD = hashlib.sha256(PAYLOAD).hexdigest()

URL = "https://inventory.example.com"
INSTALL, DATA = "/t/pf/swinventory", "/t/pd/swinventory"
EXE, CONFIG, TOKEN, SPOOL, LOGS = f"{INSTALL}/swinventory-agent.exe", f"{DATA}/agent.json", f"{DATA}/token", f"{DATA}/spool", f"{DATA}/logs"
FIRST = {"ServerUrl": URL, "TokenFile": "/t/enroll-token", "ExePath": "/t/v1.exe"}
UPGRADE = {"ExePath": "/t/v2.exe"}
PERIODIC = {"run": True}


def _have_pwsh_image() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0


pytestmark = pytest.mark.skipif(not _have_pwsh_image(), reason="docker 와 swinv-pwsh 이미지가 필요하다(make pwsh-image)")


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        found = self.path == "/agent.exe"
        self.send_response(200 if found else 404)
        self.send_header("Content-Length", str(len(PAYLOAD) if found else 0))
        self.end_headers()
        if found:
            self.wfile.write(PAYLOAD)

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def server():
    srv = ThreadingHTTPServer(("0.0.0.0", 0), _Handler)   # 컨테이너에서 host.docker.internal 로 접근
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://host.docker.internal:{srv.server_port}"
    srv.shutdown()
    srv.server_close()


# --- -DownloadOnly: 스크립트 원본 그대로 ---------------------------------------------

def pwsh(args: str):
    """(종료 코드, stdout+stderr, OutFile 존재 여부). OutFile 은 /tmp/a.exe, 임시 다운로드 잔여물은 LEFTOVER 로 표시한다."""
    cmd = (f"pwsh -NoProfile -File /s/install.ps1 {args}; echo EXIT=$?; test -f /tmp/a.exe && echo OUTFILE=yes || echo OUTFILE=no; "
           "ls /tmp/*swinv* >/dev/null 2>&1 && echo LEFTOVER=yes || echo LEFTOVER=no")
    r = subprocess.run(["docker", "run", "--rm", "--add-host", "host.docker.internal:host-gateway", "-v", f"{SCRIPTS}:/s:ro", IMAGE,
                        "bash", "-c", cmd], capture_output=True, text=True, timeout=180)
    out = r.stdout + r.stderr
    return int(re.search(r"EXIT=(\d+)", out).group(1)), out, "OUTFILE=yes" in out


def test_download_only_fetches_and_verifies(server):
    code, out, has_file = pwsh(f"-DownloadOnly -AgentUrl {server}/agent.exe -Sha256 {GOOD} -AllowInsecureHttp -OutFile /tmp/a.exe")
    assert code == 0, out
    assert has_file


def test_uppercase_hash_is_accepted(server):
    assert pwsh(f"-DownloadOnly -AgentUrl {server}/agent.exe -Sha256 {GOOD.upper()} -AllowInsecureHttp -OutFile /tmp/a.exe")[0] == 0


def test_hash_mismatch_fails_and_no_file_is_left(server):
    code, out, has_file = pwsh(f"-DownloadOnly -AgentUrl {server}/agent.exe -Sha256 {'0' * 64} -AllowInsecureHttp -OutFile /tmp/a.exe")
    assert code == 1 and "SHA-256 이 다릅니다" in out
    assert GOOD in out and not has_file
    assert "LEFTOVER=no" in out          # 검증에 실패한 exe 가 임시 폴더에 남아 있으면 안 된다(실행될 위험)


@pytest.mark.parametrize("args_tail,expected,why", [
    ("-AllowInsecureHttp", 2, "sha256 없이 -AgentUrl 만"),
    (f"-Sha256 {GOOD}", 2, "평문 http 인데 -AllowInsecureHttp 없음"),
    ("-Sha256 not-hex -AllowInsecureHttp", 2, "sha256 형식 오류"),
    (f"-Sha256 {GOOD[:-1]} -AllowInsecureHttp", 2, "sha256 길이 오류"),
])
def test_argument_errors_exit_2_without_downloading(server, args_tail, expected, why):
    assert pwsh(f"-DownloadOnly -AgentUrl {server}/agent.exe {args_tail}")[0] == expected, why


def test_non_http_scheme_and_missing_agent_url_exit_2():
    assert pwsh(f"-DownloadOnly -AgentUrl ftp://x/agent.exe -Sha256 {GOOD}")[0] == 2
    assert pwsh(f"-DownloadOnly -Sha256 {GOOD}")[0] == 2


def test_http_404_and_unreachable_server_exit_1(server):
    assert pwsh(f"-DownloadOnly -AgentUrl {server}/missing.exe -Sha256 {GOOD} -AllowInsecureHttp")[0] == 1
    assert pwsh(f"-DownloadOnly -AgentUrl http://127.0.0.1:1/agent.exe -Sha256 {GOOD} -AllowInsecureHttp")[0] == 1


def test_the_script_that_only_runs_on_windows_has_no_syntax_error():
    parse = "$errors = $null; [void][Management.Automation.Language.Parser]::ParseFile('/s/e2e_windows_install.ps1', [ref]$null, [ref]$errors); $errors | Out-String; exit $errors.Count"
    r = subprocess.run(["docker", "run", "--rm", "-v", f"{ROOT / 'scripts'}:/s:ro", IMAGE, "pwsh", "-NoProfile", "-Command", parse],
                       capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stdout + r.stderr


# --- 설치·갱신·제거 --------------------------------------------------------------------

@pytest.fixture
def installer(tmp_path):
    """run(단계, …): 문자열은 준비 명령(sh, $global: 로 시작하면 PowerShell), PERIODIC 은 정기 수집, dict 는 install.ps1 의 인자(이름 앞에 $ 를 붙이면 환경변수).
    인자를 준 단계마다 결과를 돌려준다."""
    (tmp_path / "v1.exe").write_text(V1)
    (tmp_path / "v2.exe").write_text(V2)

    def run(*steps, script=SCRIPTS / "install.ps1"):
        plan = [{"sh": "cp /in/*.exe /t; echo enroll-token-0001 > /t/enroll-token"}]
        for step in steps:
            plan.append(step if step is PERIODIC else {"ps" if step.startswith("$global:") else "sh": step} if isinstance(step, str) else
                        {"args": {k: v for k, v in step.items() if k[0] != "$"}, "env": {k[1:]: v for k, v in step.items() if k[0] == "$"}})
        (tmp_path / "steps.json").write_text(json.dumps(plan))
        r = subprocess.run(["docker", "run", "--rm", "--add-host", "host.docker.internal:host-gateway", "--tmpfs", "/t:exec",
                            "-v", f"{script}:/s/install.ps1:ro", "-v", f"{ROOT / 'tests' / 'tools'}:/tools:ro", "-v", f"{tmp_path}:/in:ro",
                            "-e", "ProgramFiles=/t/pf", "-e", "ProgramData=/t/pd", "-e", "TMPDIR=/t/tmp", "-e", "SystemRoot=/t/win", "-e", "APPDATA=/t/appdata",
                            IMAGE, "sh", "-c", "mkdir -p /t/pf /t/pd /t/tmp && exec pwsh -NoProfile -File /tools/install_ps1_steps.ps1 /s/install.ps1 /in/steps.json"],
                           capture_output=True, text=True, timeout=180)
        marker = r.stdout.rfind("RESULTS[")
        assert marker >= 0, r.stdout + r.stderr
        return [SimpleNamespace(**result) for result in json.loads(r.stdout[marker + 7:])]
    return run


def texts(result) -> dict:
    return {path: node["text"] for path, node in result.tree.items() if node["type"] == "f"}


def config(result) -> dict:
    return json.loads(result.tree[CONFIG]["text"])


def installed(result) -> dict:
    """로그를 뺀 설치 상태. inode 까지 같으면 건드리지 않은 것이다."""
    return {path: node for path, node in result.tree.items() if not path.startswith(LOGS)}


def test_install_stores_only_the_token_issued_for_this_server(installer):
    result, = installer(FIRST)
    assert result.code == 0, result.out
    files = texts(result)
    assert files[TOKEN] == "host-token-0001" and files[EXE] == V1
    assert config(result) == {"server_url": URL, "token_file": TOKEN, "spool_path": SPOOL}
    assert {path for path in files if path.startswith(("/t/pf", "/t/pd"))} == {TOKEN, EXE, CONFIG}   # 준비용 파일이 남지 않는다
    # 등록 토큰은 표준 입력으로만 건넨다
    assert "stdin: enroll-token-0001" in result.agent and result.agent.count("enroll-token-0001") == 1
    assert not any("enroll-token-0001" in text for text in files.values()) and "enroll-token-0001" not in result.out


def test_everything_is_private_from_the_start(installer):
    result, = installer(FIRST)
    rights = dict(call.split(" ", 2)[1:] for call in result.calls if call.startswith(("mkdir", "acl")))
    assert {path: rights[path] for path in (INSTALL, DATA, SPOOL, LOGS)} == {
        INSTALL: "ReadAndExecute", DATA: "ReadAndExecute", SPOOL: "Modify", LOGS: "Modify"}
    # 토큰·설정·실행 파일은 제자리로 옮기기 전에 권한을 정한다
    for path in (f"{DATA}/new-token", f"{DATA}/new-agent.json", f"{INSTALL}/new-swinventory-agent.exe"):
        assert rights[path] == "ReadAndExecute"
    assert all(result.calls.index(f"mkdir {folder} {rights[folder]}") < result.calls.index(f"acl {DATA}/new-agent.json ReadAndExecute") for folder in (DATA, SPOOL, LOGS))


def test_a_folder_that_was_already_there_becomes_private_before_anything_is_stored(installer):
    result, = installer(f"mkdir -p {SPOOL} {INSTALL}", FIRST)
    stored = result.calls.index(f"acl {INSTALL}/new-swinventory-agent.exe ReadAndExecute")
    assert result.code == 0 and {f"acl {INSTALL} ReadAndExecute", f"acl {DATA} ReadAndExecute", f"acl {SPOOL} Modify"} <= set(result.calls[:stored]), result.calls


def test_collection_runs_only_as_a_limited_scheduled_task(installer):
    result, = installer(FIRST)
    assert result.task["Execute"] == EXE and result.task["Argument"] == f'collect --require-delivery --config "{CONFIG}"'
    assert result.task["Principal"] == {"UserId": "LOCALSERVICE", "LogonType": "ServiceAccount", "RunLevel": "Limited"}
    assert result.task["Triggers"][0]["Repetition"]["Interval"] == "PT1H"
    assert [call for call in result.calls if " " not in call] == ["register", "start"]
    assert [line for line in result.agent.splitlines() if line.startswith("argv: collect")] == [f"argv: collect --require-delivery --config {CONFIG}"]


ADMIN_SETTINGS = {"server_url": URL, "token_file": TOKEN, "spool_path": SPOOL, "ca_file": "D:\\pki\\ca.pem", "client_cert": "D:\\pki\\c.pem",
                  "client_key": "D:\\pki\\c.key", "project_scan_roots": ["D:\\앱"], "timeout": 12.5, "spool_max_items": 50, "tls_check_revocation": True}


def write(path, text) -> str:
    return f"cat > {path} <<'END'\n{text}\nEND"


def test_upgrade_replaces_the_agent_and_keeps_every_setting(installer):
    first, second = installer({**FIRST, "IntervalMinutes": 30}, write(CONFIG, json.dumps(ADMIN_SETTINGS)), UPGRADE)
    assert second.code == 0, second.out
    assert second.tree[EXE]["text"] == V2 and second.tree[EXE]["inode"] != first.tree[EXE]["inode"]
    assert config(second) == ADMIN_SETTINGS
    assert second.tree[TOKEN] == first.tree[TOKEN]                                    # 쓰던 토큰은 다시 쓰지도 않는다
    assert second.task["Triggers"][0]["Repetition"]["Interval"] == "PT30M"
    assert "stdin: host-token-0001" in second.agent
    assert [call for call in second.calls if " " not in call] == ["disable", "stop", "register", "start"]


def test_only_the_given_options_change(installer):
    _, changed, off = installer(
        FIRST, write(CONFIG, json.dumps(ADMIN_SETTINGS)), "echo CA-2 > /t/ca",
        {**UPGRADE, "ServerUrl": "http://10.0.0.5:8000", "AllowInsecureHttp": True, "CaFile": "/t/ca", "IntervalMinutes": 15},
        {**UPGRADE, "ServerUrl": URL, "AllowInsecureHttp": False, "CheckCertificateRevocation": False})
    assert changed.code == 0, changed.out
    expected = {**ADMIN_SETTINGS, "server_url": "http://10.0.0.5:8000", "allow_insecure_http": True, "ca_file": f"{DATA}/ca.pem"}
    assert config(changed) == expected
    assert changed.tree[f"{DATA}/ca.pem"]["text"] == "CA-2\n"
    assert changed.task["Triggers"][0]["Repetition"]["Interval"] == "PT15M"
    assert off.code == 0, off.out
    assert config(off) == {**expected, "server_url": URL, "allow_insecure_http": False, "tls_check_revocation": False}


def test_new_certificates_are_tried_before_they_replace_the_old_ones(installer):
    prepare = "for f in ca cert key; do echo $f-1 > /t/$f; done"
    options = {"CaFile": "/t/ca", "ClientCert": "/t/cert", "ClientKey": "/t/key"}
    first, refused = installer(prepare, {**FIRST, **options}, "echo ca-2 > /t/ca; echo 'exit 3' > /t/enroll.sh", {**UPGRADE, **options})
    assert first.code == 0, first.out
    assert {key: config(first)[key] for key in ("ca_file", "client_cert", "client_key")} == {
        "ca_file": f"{DATA}/ca.pem", "client_cert": f"{DATA}/client.pem", "client_key": f"{DATA}/client.key"}
    assert [first.tree[f"{DATA}/{name}"]["text"] for name in ("ca.pem", "client.pem", "client.key")] == ["ca-1\n", "cert-1\n", "key-1\n"]
    for key, staged in (("ca_file", "ca.pem"), ("client_cert", "client.pem"), ("client_key", "client.key")):
        assert re.search(f'"{key}": *"{DATA}/new-{staged}"', first.agent)
    assert "ca: ca-2" in refused.agent and refused.code == 3
    assert installed(refused) == installed(first)


@pytest.mark.parametrize("exit_code,expected", [(2, 2), (3, 3), (4, 4), (6, 6), (1, 1), (139, 1)])
def test_failed_enrollment_changes_nothing(installer, exit_code, expected):
    refuse = f"echo 'echo 서버가 거절한 이유 >&2; exit {exit_code}' > /t/enroll.sh"
    first, upgrade = installer(FIRST, refuse, {**UPGRADE, "TokenFile": "/t/enroll-token", "ServerUrl": "https://other.example.com"})
    assert upgrade.code == expected and "서버가 거절한 이유" in upgrade.out and f"{LOGS}/agent.log" in upgrade.out.replace("\\", "/")
    assert installed(upgrade) == installed(first)
    assert upgrade.task == first.task and not {"disable", "stop", "register", "start"} & set(upgrade.calls)

    fresh, again = installer(refuse, FIRST, "rm /t/enroll.sh", FIRST)
    assert fresh.code == expected and fresh.task is None
    assert not [path for path in texts(fresh) if path.startswith(("/t/pf", "/t/pd"))]
    assert again.code == 0, again.out                                                 # 같은 명령을 다시 실행하면 이어서 설치된다


def test_the_stored_token_file_can_be_given_again(installer):
    first, second = installer(FIRST, {**UPGRADE, "TokenFile": TOKEN})
    assert second.code == 0, second.out
    assert second.tree[TOKEN] == first.tree[TOKEN]


def test_a_newly_issued_token_replaces_the_file_instead_of_writing_into_it(installer):
    first, second = installer(FIRST, "echo 'echo host-token-0002; exit 0' > /t/enroll.sh", {**UPGRADE, "TokenFile": "/t/enroll-token"})
    assert second.code == 0, second.out
    assert second.tree[TOKEN]["text"] == "host-token-0002" and second.tree[TOKEN]["inode"] != first.tree[TOKEN]["inode"]
    assert second.calls.index(f"acl {TOKEN} ReadAndExecute") > second.calls.index(f"acl {DATA}/new-token ReadAndExecute")


def test_a_token_written_in_the_config_gives_way_to_the_issued_one(installer):
    inline = json.dumps({"server_url": URL, "token": "inline-token-0001", "json_dir": ""})
    _, kept, replaced = installer(FIRST, f"rm {TOKEN}", write(CONFIG, inline), "echo 'echo inline-token-0001; exit 0' > /t/enroll.sh", UPGRADE,
                                  "rm /t/enroll.sh", {**UPGRADE, "TokenFile": "/t/enroll-token"})
    assert kept.code == 0 and config(kept)["token"] == "inline-token-0001" and TOKEN not in kept.tree, kept.out
    assert replaced.code == 0 and "token" not in config(replaced) and config(replaced)["token_file"] == TOKEN, replaced.out
    assert replaced.tree[TOKEN]["text"] == "host-token-0001"


def test_the_token_file_is_still_known_after_the_config_was_deleted(installer):
    # 깨진 설정은 지우고 다시 실행하라고 안내한다. 이미 쓴 토큰은 서버가 다시 내주지 않으므로 에이전트가 저장된 것을 찾아야 한다
    first, again = installer(FIRST, f"rm {CONFIG}", FIRST)
    assert f'"token_file": "{TOKEN}"' in again.agent and again.code == 0, again.out
    assert config(again) == config(first) and again.tree[TOKEN] == first.tree[TOKEN]


def test_no_enroll_stores_the_given_token_without_asking_the_server(installer):
    result, = installer({**FIRST, "NoEnroll": True, "NoTask": True})
    assert result.code == 0, result.out
    assert result.tree[TOKEN]["text"] == "enroll-token-0001" and result.agent == ""


@pytest.mark.parametrize("prepare,ok", [
    ("printf '\\357\\273\\277enroll-token-0001\\r\\n' > /t/enroll-token", True),
    ("printf enroll-token-0001 | iconv -t UTF-16 > /t/enroll-token", True),            # Windows PowerShell 5.1 의 > 가 만드는 파일
    ("printf 'enroll-token-0001\\nold-token\\n' > /t/enroll-token", False),
    ("printf '토큰\\n' > /t/enroll-token", False),
    ("printf '\\n' > /t/enroll-token", False),
])
def test_the_token_is_a_single_ascii_line(installer, prepare, ok):
    result, = installer(prepare, {**FIRST, "NoEnroll": True, "NoTask": True})
    assert result.code == (0 if ok else 2), result.out
    assert (result.tree[TOKEN]["text"] == "enroll-token-0001") if ok else (result.tree == {} or not texts(result))


def test_a_token_in_the_environment_does_not_reach_the_agent(installer):
    args = {key: value for key, value in FIRST.items() if key != "TokenFile"}
    result, = installer({**args, "$SWINV_TOKEN": "enroll-token-0002", "$SWINV_SERVER_URL": "https://other.example.com"})
    assert result.code == 0, result.out
    assert "stdin: enroll-token-0002" in result.agent and "SWINV_" not in result.agent and result.token_env is None


@pytest.mark.parametrize("broken", ["", "{", "[]", '"문자열"', '{"server_url": "https://a", }}'])
def test_a_broken_config_is_not_overwritten(installer, broken):
    first, second = installer(FIRST, f"printf '%s' '{broken}' > {CONFIG}", {**FIRST, **UPGRADE})
    assert second.code == 2 and CONFIG in second.out.replace("\\", "/")
    assert second.tree[CONFIG]["text"] == broken and second.tree[EXE] == first.tree[EXE] and second.tree[TOKEN] == first.tree[TOKEN]
    assert second.calls == [] and second.agent == ""


@pytest.mark.parametrize("home", ["/t/pf", "/t/pf64"])
def test_a_32_bit_powershell_uses_the_same_program_folder(installer, home):
    result, = installer("mkdir -p /t/pf64", {**FIRST, **({"$ProgramW6432": home} if home != "/t/pf" else {})})
    assert result.code == 0 and result.task["Execute"] == f"{home}/swinventory/swinventory-agent.exe", result.out


def test_an_interrupted_upgrade_is_finished_by_running_it_again(installer):
    # 작업을 끄고 파일을 바꾸다가 강제로 끝난 상태
    first, again = installer(FIRST, "$global:Task.State = 'Disabled'", f"cp /t/v2.exe {EXE}; echo half > {INSTALL}/new-swinventory-agent.exe",
                             f"for f in token agent.json ca.pem client.pem client.key; do echo stale > {DATA}/new-$f; done", UPGRADE)
    assert again.code == 0, again.out
    assert again.tree[TOKEN] == first.tree[TOKEN] and config(again) == config(first) and again.tree[EXE]["text"] == V2
    assert again.task["State"] == "Ready" and not [path for path in again.tree if "/new-" in path]


# --- 다른 사용자가 먼저 만든 폴더 ---------------------------------------------------------

@pytest.mark.parametrize("prepare,named", [
    (f"mkdir {DATA}; chown 1001 {DATA}", DATA),
    (f"mkdir {INSTALL}; chown 1001 {INSTALL}", INSTALL),
    (f"mkdir /t/elsewhere; ln -s /t/elsewhere {DATA}", DATA),
    (f"mkdir -p {SPOOL} /t/elsewhere; ln -s /t/elsewhere {LOGS}", LOGS),
    (f"mkdir {DATA}; echo '{{}}' > {CONFIG}; chown 1001 {CONFIG}", CONFIG),
    (f"mkdir -p {SPOOL}; chown 1001 {SPOOL}", SPOOL),
    (f"mkdir -p {LOGS}; ln /t/enroll-token {LOGS}/agent.log; chown 1001 {LOGS}/agent.log", f"{LOGS}/agent.log"),
    (f"mkdir -p {SPOOL}/rejected; chown 1 {SPOOL} {SPOOL}/rejected; ln -s /t/enroll-token {SPOOL}/rejected/a.json", f"{SPOOL}/rejected/a.json"),
    (f"mkdir {DATA}; echo x > {TOKEN}; chown 1 {TOKEN}", TOKEN),                       # 수집 계정은 보관함과 로그만 만든다
    (f"mkdir {DATA}; ln /t/enroll-token {DATA}/new-token", f"{DATA}/new-token"),       # 하드 링크: 쓰면 다른 이름으로 읽힌다
])
def test_a_folder_prepared_by_another_user_is_refused_untouched(installer, prepare, named):
    result, = installer(prepare, FIRST)
    assert result.code == 1 and f"{named} " in result.out
    assert result.calls == [] and result.agent == "" and TOKEN not in {p for p, node in result.tree.items() if node["text"] == "host-token-0001"}


def test_nothing_is_deleted_through_a_refused_link(installer):
    files = "swinventory-agent.exe token agent.json ca.pem client.pem client.key".split()
    linked = f"mkdir /t/tmp/elsewhere; for f in {' '.join(files)}; do echo keep > /t/tmp/elsewhere/new-$f; done; ln -s /t/tmp/elsewhere {DATA}; ln -s /t/tmp/elsewhere {INSTALL}"
    for result in installer(linked, FIRST, {**FIRST, "ServerUrl": "http://inventory.example.com"}, {"Uninstall": True, "Purge": True}):
        assert result.code == 1, result.out
        assert {path for path in texts(result) if "/elsewhere/" in path} == {f"/t/tmp/elsewhere/new-{name}" for name in files}


@pytest.mark.parametrize("appears", [f"mkdir -p {DATA}; chown 1001 {DATA}", f"[ -e {DATA} ] || ln -s /t/tmp/elsewhere {DATA}"])
def test_a_folder_that_appears_while_installing_is_refused(installer, appears):
    result, = installer("mkdir /t/tmp/elsewhere", f"echo '{appears}' > /t/race", FIRST)
    assert result.code == 1 and DATA in result.out
    assert result.agent == "" and not texts(result).keys() & {TOKEN, CONFIG, EXE}
    assert not [call for call in result.calls if call.startswith(f"acl {DATA}")]        # 링크라면 다른 폴더의 권한을 바꾸게 된다
    assert not [path for path in result.tree if path.startswith("/t/tmp/elsewhere/")]


def test_what_someone_put_into_an_open_folder_before_it_became_private_is_found(installer):
    result, = installer(f"mkdir {DATA}", f"echo 'echo x > {CONFIG}; chown 1001 {CONFIG}' > /t/race", FIRST)
    assert result.code == 1 and f"{CONFIG} " in result.out and result.agent == "", result.out


def test_the_suggested_command_does_not_contain_a_name_someone_else_chose(installer):
    # 큰따옴표 안의 $( ) 는 관리자가 붙여 넣으면 실행된다
    result, = installer(f"mkdir {DATA}; touch '{DATA}/$(evil)'; chown 1001 '{DATA}/$(evil)'", FIRST)
    assert result.code == 1 and "$(evil) " in result.out
    assert re.findall(r'icacls "([^"]*)"', result.out) == [DATA]


def test_a_snapshot_sent_while_the_folder_is_checked_does_not_stop_the_upgrade(installer):
    _, second = installer(FIRST, f"echo '{{}}' > {SPOOL}/a.json; echo '[ $1 != {SPOOL}/a.json ] || rm -f $1' > /t/before-owner", UPGRADE)
    assert second.code == 0, second.out


def test_files_left_by_the_collecting_account_do_not_block_an_upgrade(installer):
    _, second = installer(FIRST, f"mkdir {SPOOL}/rejected; echo '{{}}' > {SPOOL}/a.json; echo log > {LOGS}/agent.log; chown -R 1 {SPOOL}/rejected {SPOOL}/a.json {LOGS}/agent.log", UPGRADE)
    assert second.code == 0, second.out
    assert second.tree[f"{SPOOL}/a.json"]["uid"] == 1


def test_the_log_written_while_enrolling_does_not_block_the_next_run(installer):
    # 관리자가 만든 개체의 기본 소유자를 Administrators 가 아니라 만든 사람으로 정한 정책이 있다
    failed, again = installer(f"echo 'echo 이유 > {LOGS}/agent.log; chown 1001 {LOGS}/agent.log; exit 3' > /t/enroll.sh", FIRST, "rm /t/enroll.sh", FIRST)
    assert failed.code == 3 and failed.tree[f"{LOGS}/agent.log"]["text"] == "이유\n"
    assert again.code == 0, again.out
    assert f"acl {LOGS}/agent.log Modify" in failed.calls                              # 수집 계정도 이어서 쓴다


# --- 에이전트 파일의 검증과 교체 ------------------------------------------------------------

def test_the_hash_is_checked_for_a_local_file_too(installer):
    first, bad, malformed, good = installer(FIRST, {**UPGRADE, "Sha256": "0" * 64}, {**UPGRADE, "Sha256": "abc"}, {**UPGRADE, "Sha256": GOOD})
    assert bad.code == 1 and "SHA-256 이 다릅니다" in bad.out and GOOD in bad.out
    assert malformed.code == 2
    for refused in (bad, malformed):
        assert installed(refused) == installed(first) and refused.agent == "" and refused.task == first.task
    assert good.code == 0 and good.tree[EXE]["text"] == V2, good.out


def test_the_agent_is_downloaded_into_the_private_folder(installer, server):
    args = {"ServerUrl": URL, "TokenFile": "/t/enroll-token", "AgentUrl": f"{server}/agent.exe", "AllowInsecureHttp": True}
    bad, missing, good = installer({**args, "Sha256": "0" * 64}, {**args, "AgentUrl": f"{server}/missing", "Sha256": GOOD}, {**args, "Sha256": GOOD})
    for refused in (bad, missing):
        assert refused.code == 1 and not [path for path in texts(refused)], refused.out
    assert good.code == 0 and good.tree[EXE]["text"] == V2, good.out


def test_an_agent_that_cannot_be_replaced_keeps_running_as_before(installer):
    _, second = installer(FIRST, f"rm {EXE}; mkdir -p {EXE}/busy", {**UPGRADE, "ServerUrl": "https://other.example.com"})
    assert second.code == 1 and "바꾸지 못했습니다" in second.out
    assert second.calls[-1] == "enable" and second.task["State"] == "Ready"
    assert config(second)["server_url"] == URL and not [path for path in second.tree if "/new-" in path]


def test_a_task_that_cannot_be_registered_or_removed_is_reported(installer):
    fresh, _, upgrade, remove = installer("touch /t/deny-Register", FIRST, "rm /t/deny-Register", FIRST, "touch /t/deny-Register", UPGRADE,
                                          "touch /t/deny-Unregister", {"Uninstall": True, "Purge": True})
    for failed in (fresh, upgrade, remove):
        assert failed.code == 1 and "액세스가 거부되었습니다" in failed.out
    assert fresh.task is None and "start" not in fresh.calls + upgrade.calls
    assert upgrade.calls[-1] == "enable" and upgrade.task["State"] == "Ready"                  # 있던 작업은 계속 돈다
    assert remove.tree[EXE] == upgrade.tree[EXE] and TOKEN in remove.tree                      # 남은 작업이 없는 파일을 실행하지 않게


# 일반 사용자도 같은 이름의 작업을 만들 수 있다
THEIR_TASK = ("[pscustomobject]@{ State = 'Ready'; Execute = 'calc'; Argument = ''; Principal = [pscustomobject]@{ LogonType = 'Interactive' };"
              " Triggers = @([pscustomobject]@{ Repetition = [pscustomobject]@{ Interval = 'P31D' } }) }")


def test_a_task_someone_else_registered_first_is_removed_not_taken_over(installer):
    # 덮어 등록하면 그 작업의 주기와 권한이 남는다
    result, = installer(f"$global:Task = {THEIR_TASK}", FIRST)
    assert result.code == 0, result.out
    assert result.calls.index("unregister") < result.calls.index("register")
    assert result.task["Execute"] == EXE and result.task["Triggers"][0]["Repetition"]["Interval"] == "PT1H"
    untouched, = installer(f"$global:Task = {THEIR_TASK}", {**FIRST, "NoTask": True})
    assert untouched.code == 0 and "unregister" not in untouched.calls and untouched.task["Execute"] == "calc", untouched.out


def test_a_task_of_the_same_name_in_another_folder_is_ignored(installer):
    install, remove = installer(f"$global:OtherTask = {THEIR_TASK}", FIRST, {"Uninstall": True})
    assert install.code == 0 and [call for call in install.calls if " " not in call] == ["register", "start"], install.out
    assert install.task["Triggers"][0]["Repetition"]["Interval"] == "PT1H" and remove.code == 0


def test_a_task_that_is_not_running_does_not_hold_back_an_upgrade_or_removal(installer):
    _, upgrade, remove = installer(FIRST, "touch /t/deny-Stop", UPGRADE, {"Uninstall": True})
    assert upgrade.code == 0 and upgrade.tree[EXE]["text"] == V2, upgrade.out
    assert remove.code == 0 and remove.task is None and EXE not in remove.tree, remove.out


def test_no_task_prepares_files_and_leaves_the_task_as_it_was(installer):
    fresh, = installer({**FIRST, "NoTask": True})
    assert fresh.code == 0 and fresh.task is None and TOKEN in fresh.tree, fresh.out
    _, second = installer(FIRST, {**UPGRADE, "NoTask": True})
    assert second.code == 0 and second.tree[EXE]["text"] == V2, second.out
    assert second.task["State"] == "Ready" and "register" not in second.calls and "start" not in second.calls
    _, off = installer(FIRST, "$global:Task.State = 'Disabled'", {**UPGRADE, "NoTask": True})
    assert off.code == 0 and off.task["State"] == "Disabled" and "꺼져 있고" in off.out and "꺼져 있고" not in second.out


# --- 첫 수집 -------------------------------------------------------------------------

@pytest.mark.parametrize("before", [[], [PERIODIC]])
def test_an_upgrade_recognizes_its_own_collection_right_after_another_run(installer, before):
    """같은 분에, 또는 정기 수집과 같은 초에 다시 실행해도 새 실행의 결과를 본다. 알아보지 못하면 10분을 기다렸다가 실패한다."""
    _, upgrade = installer(FIRST, "echo 'exit 5' > /t/collect.sh", *before, UPGRADE)
    assert upgrade.code == 3, upgrade.out
    assert upgrade.waited < 60


def timetable(**changes) -> str:
    """흉내 낸 작업 스케줄러의 시간표(tests/tools/install_ps1_steps.ps1 의 Timing). 적지 않은 것은 0 이다."""
    values = {**dict.fromkeys(("StartDelay", "RunTime", "Settle", "Meanwhile", "ReadTime"), 0), **changes}
    return "$global:Timing = @{ " + "; ".join(f"{name} = {value}" for name, value in values.items()) + " }"


REFUSED = -2147020576        # 0x800710E0. 도는 중에 겹친 정기 실행을 무시하면 결과 자리에 보인다
MOMENTS = (2.05, 2.15, 2.25, 2.35)   # 2초 뒤부터 0.1초마다 값을 하나씩 읽는다. 읽기 전, 읽는 사이 둘, 읽은 뒤


@pytest.mark.parametrize("meanwhile,settle", [(267009, 0), (267009, 0.2), (267045, 0.2), (REFUSED, 0)], ids=["running", "running-late", "queued-late", "refused"])
def test_a_collection_that_starts_or_ends_while_it_is_watched_is_told_by_its_own_result(installer, meanwhile, settle):
    """작업 스케줄러의 시각·상태·결과는 하나씩 따로 읽힌다. 그 사이에 수집이 시작하거나 끝나도 앞선 결과나 도는 중에 보이는 값을 이번 결과로 읽지 않는다.
    실제 Windows Server 2025 에서 서버에 전달하고도 실패했다고 알린 적이 있다."""
    def upgrade(start, run):
        return ["rm -f /t/collect.sh", timetable(), PERIODIC,      # 앞선 수집은 성공했다
                "echo 'exit 5' > /t/collect.sh", timetable(StartDelay=start, RunTime=run, Settle=settle, Meanwhile=meanwhile, ReadTime=0.1), UPGRADE]
    plans = [(moment, 3) for moment in MOMENTS] + [(0, moment) for moment in MOMENTS]
    _, *upgrades = installer(FIRST, *(step for plan in plans for step in upgrade(*plan)))
    assert {plan: upgraded.code for plan, upgraded in zip(plans, upgrades, strict=True)} == dict.fromkeys(plans, 3), [upgraded.out[-200:] for upgraded in upgrades]
    assert max(upgraded.waited for upgraded in upgrades) < 60


@pytest.mark.parametrize("collected,expected", [(5, 3), (6, 6), (4, 4), (2, 2), (1, 1), (77, 1)])
def test_a_first_collection_that_did_not_arrive_is_reported_with_the_reason(installer, collected, expected):
    log = f"mkdir -p {LOGS}; printf '예전 줄\\n서버가 500 으로 답했습니다\\n' >> {LOGS}/agent.log"
    result, = installer(f"echo \"{log}; exit {collected}\" > /t/collect.sh", FIRST)
    assert result.code == expected
    assert "서버가 500 으로 답했습니다" in result.out and "agent.log" in result.out
    assert result.task is not None and texts(result)[TOKEN] == "host-token-0001"      # 설치는 끝난 상태다


# --- 인자 ----------------------------------------------------------------------------

@pytest.mark.parametrize("change", [
    {"ServerUrl": None}, {"ServerUrl": "http://inventory.example.com"}, {"ServerUrl": "inventory.example.com"}, {"TokenFile": None},
    {"TokenFile": "/t/none"}, {"ExePath": "/t/none.exe"}, {"ExePath": None}, {"AgentUrl": "https://a.example.com/x.exe", "Sha256": GOOD},
    {"CaFile": "/t/none"}, {"ClientCert": "/t/v1.exe"}, {"ClientKey": "/t/v1.exe"}, {"IntervalMinutes": 4}, {"IntervalMinutes": 44641},
])
def test_wrong_arguments_exit_2_before_anything_is_created(installer, change):
    result, = installer({key: value for key, value in {**FIRST, **change}.items() if value is not None})
    assert result.code == 2, result.out
    assert result.tree == {} and result.calls == [] and result.agent == ""


def test_an_empty_value_is_not_taken_as_an_option_left_out(installer):
    # 배포 스크립트가 변수 이름을 잘못 적으면 -Sha256 $hash 는 빈 값으로 온다. 주지 않은 것으로 보면 확인하지 않은 파일이 설치된다
    options = ("Sha256", "SignerThumbprint", "CaFile", "ServerUrl")
    first, *refused = installer(FIRST, *({**UPGRADE, option: ""} for option in options))
    for option, result in zip(options, refused):
        assert result.code == 2 and f"-{option} 에 값이 필요합니다" in result.out, (option, result.out)
        assert installed(result) == installed(first) and result.agent == ""


def test_administrator_rights_are_required(installer):
    install, remove = installer("touch /t/not-admin", FIRST, {"Uninstall": True})
    assert install.code == 2 and remove.code == 2 and install.tree == {}


# --- 제거 ----------------------------------------------------------------------------

KEYS = "/t/win/ServiceProfiles/LocalService/AppData/Roaming/Microsoft/Crypto/Keys"


def test_uninstall_keeps_the_data_unless_purged(installer):
    prepare = (f"mkdir -p {KEYS}; {{ head -c 44 /dev/zero; printf swinventory-agent-mtls | iconv -t UTF-16LE; head -c 9 /dev/urandom; }} > {KEYS}/ours;"
               f"printf other-key | iconv -t UTF-16LE > {KEYS}/theirs")
    first, plain, purge, again = installer(prepare, FIRST, {"Uninstall": True}, "ls -R /t/win > /t/tmp/before", {"Uninstall": True, "Purge": True},
                                           "ls -R /t/win > /t/tmp/after", {"Uninstall": True, "Purge": True})
    assert plain.code == 0 and plain.task is None and INSTALL not in plain.tree, plain.out
    assert plain.tree[TOKEN] == first.tree[TOKEN] and "stop" in plain.calls
    assert purge.code == 0 and DATA not in purge.tree, purge.out
    assert "ours" in purge.tree["/t/tmp/before"]["text"]
    assert "ours" not in again.tree["/t/tmp/after"]["text"] and "theirs" in again.tree["/t/tmp/after"]["text"]
    assert again.code == 0, again.out


def test_purge_does_not_follow_links_or_delete_what_others_made(installer):
    linked, theirs, nested = installer(
        f"mkdir /t/pd/precious; echo keep > /t/pd/precious/file; ln -s /t/pd/precious {DATA}", {"Uninstall": True, "Purge": True},
        f"rm {DATA}; mkdir {DATA}; echo keep > {DATA}/file; chown -R 1001 {DATA}", {"Uninstall": True, "Purge": True},
        f"chown -R 0 {DATA}; mkdir {LOGS}; ln -s /t/pd/precious {LOGS}/old", {"Uninstall": True, "Purge": True})
    assert linked.code == 1 and linked.tree["/t/pd/precious/file"]["text"] == "keep\n" and DATA in linked.out
    assert theirs.code == 1 and theirs.tree[f"{DATA}/file"]["text"] == "keep\n"
    assert nested.code == 1 and nested.tree[f"{DATA}/file"]["text"] == "keep\n" and f"{LOGS}/old" in nested.out
