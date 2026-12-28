"""deploy/agent/install.sh. 시스템 경로를 임시 폴더로, 계정과 systemd 명령을 대역으로 바꿔 설치 과정 전체를 실행한다."""
import hashlib
import json
import os
import re
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import threading
import time
import zipapp
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "agent" / "install.sh"
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
PAYLOAD = b"fake-agent-bytes-\x00\xff"
GOOD = hashlib.sha256(PAYLOAD).hexdigest()
ENROLL_TOKEN = "shared-enrollment-token"
HOST_TOKEN = "token-of-this-host"
URL = "https://inventory.example.com"
HANG = 300                          # 초. 멈춘 것만 끊는다. 바쁜 컴퓨터에서는 설치 한 번이 1분 가까이 걸린다


# --- 내려받기 ------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/agent.pyz":
            self.send_response(200)
            self.send_header("Content-Length", str(len(PAYLOAD)))
            self.end_headers()
            self.wfile.write(PAYLOAD)
        elif self.path == "/moved.pyz":
            self.send_response(302)
            self.send_header("Location", "/agent.pyz")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def listen():
    running = []

    def start(cert=None) -> int:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        if cert:
            context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            context.load_cert_chain(cert)
            srv.socket = context.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        running.append(srv)
        return srv.server_port
    yield start
    for srv in running:
        srv.shutdown()
        srv.server_close()


@pytest.fixture
def server(listen):
    return f"http://127.0.0.1:{listen()}"


def run(*args, env=None, path=None):
    e = {**os.environ, **(env or {})}
    if path is not None:
        e["PATH"] = path
    return subprocess.run(["/bin/sh", str(SCRIPT), *args], capture_output=True, text=True, env=e, timeout=HANG)


def download(server, sha=GOOD, **kw):
    return run("--download-only", "--agent-url", f"{server}/agent.pyz", "--sha256", sha, "--allow-insecure-http", **kw)


def test_download_only_fetches_and_verifies_the_agent(server):
    r = download(server)
    assert r.returncode == 0, r.stderr
    path = Path(r.stdout.strip().splitlines()[-1])
    try:
        assert path.read_bytes() == PAYLOAD
    finally:
        path.unlink(missing_ok=True)


def test_uppercase_sha256_is_accepted(server):
    r = download(server, sha=GOOD.upper())
    assert r.returncode == 0, r.stderr
    Path(r.stdout.strip().splitlines()[-1]).unlink(missing_ok=True)


def test_hash_mismatch_fails_and_leaves_no_file_behind(server, tmp_path):
    out = tmp_path / "agent.pyz"
    r = download(server, "0" * 64, env={"TMPDIR": str(tmp_path)})
    assert r.returncode == 1 and "SHA-256 이 다릅니다" in r.stderr
    assert GOOD in r.stderr and "0" * 64 in r.stderr             # 실제 값과 기대 값을 함께 보여줘 원인을 알 수 있게
    r = run("--download-only", "--agent-url", f"{server}/agent.pyz", "--sha256", "0" * 64, "--allow-insecure-http", "--out", str(out),
            env={"TMPDIR": str(tmp_path)})
    assert r.returncode == 1 and not list(tmp_path.iterdir())     # 검증에 실패한 파일은 남기지 않는다(실행 금지)


def test_a_redirect_is_refused_even_when_the_hash_would_match(server, tmp_path):
    """따라가면 HTTPS 로 연 주소가 다른 호스트나 HTTP 로 넘길 수 있다."""
    r = run("--download-only", "--agent-url", f"{server}/moved.pyz", "--sha256", GOOD, "--allow-insecure-http", env={"TMPDIR": str(tmp_path)})
    assert r.returncode == 1 and "302" in r.stderr and "Traceback" not in r.stderr and not list(tmp_path.iterdir())


def test_out_option_writes_the_verified_file(server, tmp_path):
    out = tmp_path / "agent.pyz"
    r = run("--download-only", "--agent-url", f"{server}/agent.pyz", "--sha256", GOOD, "--allow-insecure-http", "--out", str(out))
    assert r.returncode == 0 and out.read_bytes() == PAYLOAD


@pytest.mark.parametrize("args,why", [
    ([], "agent-url 없음"),
    (["--agent-url", "http://127.0.0.1:1/agent.pyz", "--allow-insecure-http"], "sha256 없이 agent-url 만"),
    (["--agent-url", "http://127.0.0.1:1/agent.pyz", "--sha256", GOOD], "평문 http 인데 --allow-insecure-http 없음"),
    (["--agent-url", "ftp://x/agent.pyz", "--sha256", GOOD, "--allow-insecure-http"], "http(s) 가 아닌 스킴"),
    (["--agent-url", "https://x/agent.pyz", "--sha256", "not-hex"], "sha256 형식 오류"),
    (["--agent-url", "https://x/agent.pyz", "--sha256", GOOD[:-1]], "sha256 길이 오류"),
])
def test_argument_errors_exit_2_before_any_download(args, why):
    r = run("--download-only", *args)
    assert r.returncode == 2, why


def test_http_404_and_unreachable_server_fail_with_exit_1(server):
    r = run("--download-only", "--agent-url", f"{server}/missing.pyz", "--sha256", GOOD, "--allow-insecure-http")
    assert r.returncode == 1 and "404" in r.stderr and "Traceback" not in r.stderr
    r = run("--download-only", "--agent-url", "http://127.0.0.1:1/agent.pyz", "--sha256", GOOD, "--allow-insecure-http")
    assert r.returncode == 1 and "내려받지 못했습니다" in r.stderr and "Traceback" not in r.stderr


def test_download_needs_only_python_besides_basic_tools(server, tmp_path):
    """최소 설치 서버에는 curl·wget·sha256sum 이 없을 수 있다."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for tool in ("mktemp", "rm", "tr", "grep", "sed", "dirname", "mv"):
        (bindir / tool).symlink_to(shutil.which(tool, path=SYSTEM_PATH))
    (bindir / "python3").symlink_to(Path(sys.base_prefix) / "bin" / "python3")
    script = tmp_path / "install.sh"          # 스크립트가 PATH 뒤에 붙이는 시스템 폴더를 뺀 사본
    script.write_text(re.sub(r"^PATH=.*\n", "", SCRIPT.read_text(encoding="utf-8"), flags=re.M), encoding="utf-8")
    for sha, code in ((GOOD, 0), ("f" * 64, 1)):
        out = tmp_path / sha
        r = subprocess.run(["/bin/sh", script, "--download-only", "--agent-url", f"{server}/agent.pyz", "--sha256", sha, "--allow-insecure-http", "--out", out],
                           capture_output=True, text=True, env={"PATH": str(bindir), "TMPDIR": str(tmp_path)}, timeout=HANG)
        assert r.returncode == code and out.exists() == (code == 0), r.stderr


def test_system_commands_are_found_from_a_bare_shell():
    """su 로 얻은 셸의 PATH 에는 sbin 이 없다."""
    r = run("--help", path="/nowhere")
    assert r.returncode == 0 and "종료 코드" in r.stdout


# --- 계정 ----------------------------------------------------------------------

def test_install_requires_root_but_download_only_does_not():
    if os.geteuid() == 0:
        pytest.skip("root 로 실행 중")
    r = run("--server-url", "https://x.example.com", "--token", "t")
    assert r.returncode == 2 and "root" in r.stderr


# --- 설치 과정의 대역 -------------------------------------------------------------

FAKES = {
    "id": '''
case "$1" in
  -u) [ $# -gt 1 ] || { echo 0; exit; }
      grep -qx "$2" "$BOX/accounts" || exit 1; echo "${FAKE_UID:-991}" ;;
  -gn) echo "$2" ;;
  -g) echo "${FAKE_GID:-991}" ;;
  -G) echo "${FAKE_GROUPS:-991}" ;;
esac''',
    "getent": '''
grep -qx "$2" "$BOX/accounts" || exit 2
case "$1" in
  passwd) printf '%s:x:991:991::%s:%s\\n' "$2" "${FAKE_HOME:-$BOX/root/var/lib/swinventory}" "${FAKE_SHELL:-/usr/sbin/nologin}" ;;
  group) printf '%s:x:991:%s\\n' "$2" "${FAKE_MEMBERS:-}" ;;
esac''',
    "useradd": '''
[ -z "${FAKE_USERADD:-}" ] || exit "$FAKE_USERADD"
case "$*" in *' --shell /'*) ;; *) echo 'useradd: invalid shell' >&2; exit 3 ;; esac
for name; do :; done
echo "$name" >> "$BOX/accounts"''',
    "userdel": 'echo "$1" > "$BOX/deleted"',
    "runuser": '''
[ "$1" = -u ] && [ "$3" = -- ] || exit 90
echo "$2" >> "$BOX/runuser"
shift 3
exec "$@"''',
    # 소유자를 정하는 인자는 root 가 아니면 쓸 수 없다. 실패할 순서는 FAKE_INSTALL 로 정한다
    "install": '''
echo "$*" >> "$BOX/install"
[ "$(wc -l < "$BOX/install")" -ne "${FAKE_INSTALL:-0}" ] || { echo 'No space left on device' >&2; exit 28; }
n=$#
while [ $n -gt 0 ]; do
  case "$1" in -o|-g) shift 2; n=$((n - 2)) ;; *) set -- "$@" "$1"; shift; n=$((n - 1)) ;; esac
done
exec /usr/bin/install "$@"''',
    "chown": 'echo "chown $*" >> "$BOX/owners"',
    "chgrp": 'echo "chgrp $*" >> "$BOX/owners"',
    "stat": 'if [ -f "$BOX/state-owner" ]; then cat "$BOX/state-owner"; else exec /usr/bin/stat "$@"; fi',
    "systemd-analyze": '''
[ "$1" = calendar ] || exit 90
[ "$2" != -- ] || shift
shift
for value; do
  case "$value" in
    hourly|daily|'*:0/30'|'*-*-* 02:00:00') echo "    Next elapse: Fri 2026-12-25 02:00:00 UTC" ;;
    2020-01-01) echo "    Next elapse: never" ;;
    *) echo "Failed to parse calendar specification '$value': Invalid argument" >&2; exit 1 ;;
  esac
done''',
    # start 는 유닛의 ExecStart 를 그대로 실행하고 SuccessExitStatus 를 따른다. 켜진 타이머는 timers 에 있고, 유닛 파일이 있어야 켜고 끌 수 있다
    "systemctl": '''
echo "$*" >> "$BOX/systemctl"
units=$BOX/root/etc/systemd/system
for last; do :; done
case "$1" in
  enable) [ -e "$units/$last" ] && : > "$BOX/timers/$last" ;;
  disable) [ -e "$units/$last" ] && rm "$BOX/timers/$last" ;;
  reset-failed) shift; for unit; do rm -f "$BOX/failed/$unit"; done ;;
  stop) cp "$BOX/root/usr/local/lib/swinventory/swinventory-agent.pyz" "$BOX/stopped-agent" 2>/dev/null || : ;;
  start)
    unit=$units/$2
    status=0; $(sed -n 's/^ExecStart=//p' "$unit") 2>> "$BOX/journal" || status=$?
    echo "$status" > "$BOX/$2.status"
    case " 0 $(sed -n 's/^SuccessExitStatus=//p' "$unit") " in *" $status "*) ;; *) : > "$BOX/failed/$2"; echo "Job for $2 failed" >&2; exit 1 ;; esac ;;
  show)
    value=
    case "$3" in
      ExecMainCode) value=${FAKE_MAIN_CODE:-1} ;;
      ExecMainStatus) value=$(cat "$BOX/$4.status") ;;
      InvocationID) value=0123abcd ;;
      NextElapseUSecRealtime) [ ! -e "$BOX/timers/$4" ] || value=${FAKE_NEXT-Fri 2026-12-25 02:00:00 UTC} ;;
    esac
    echo "$3=$value" ;;
esac''',
    "journalctl": 'cat "$BOX/journal"',
}

# 받은 것을 agent.log 에 남기고, 종료 코드와 발급할 토큰은 환경변수로 정한다
AGENT_MAIN = '''
import json, os, sys
command, config = sys.argv[1], json.load(open(sys.argv[sys.argv.index("--config") + 1], encoding="utf-8"))
def read(path):
    return open(path, encoding="utf-8").read() if path and os.path.exists(path) else None
seen = {"argv": sys.argv, "config": config, "env": [name for name in os.environ if name.startswith("SWINV_")], "cwd": os.getcwd(),
        "modes": [oct(os.stat(path).st_mode) for path in (os.path.dirname(sys.argv[0]), sys.argv[0], sys.argv[sys.argv.index("--config") + 1])],
        "token": read(config.get("token_file")), "ca": read(config.get("ca_file")), "key": read(config.get("client_key")),
        "stdin": sys.stdin.read() if command == "enroll" else None}
with open(os.environ["BOX"] + "/agent.log", "a", encoding="utf-8") as log:
    log.write(json.dumps(seen) + "\\n")
code = int(os.environ.get("FAKE_" + command.upper(), 0))
print(f"{command} 의 안내", file=sys.stderr)
if command == "enroll" and not code:
    print(os.environ.get("FAKE_ISSUED", "token-of-this-host"))
sys.exit(code)
'''
HELPER = 'date > "$1/collection_status.txt"\nif [ -n "${FAKE_HELPER:-}" ]; then echo "docker 로 조회하지 못했습니다" >&2; exit 1; fi\n'


@pytest.fixture(scope="session")
def agents(tmp_path_factory):
    """(지금 설치된 것, 새 것). 헬퍼와 시리얼 규칙은 진짜 .pyz 와 같은 자리에 있다."""
    built = []
    for version in ("old", "new"):
        app = tmp_path_factory.mktemp(version) / "app"
        (app / "swinventory" / "agent").mkdir(parents=True)
        (app / "swinventory" / "common").mkdir()
        for package in ("", "agent", "common"):
            (app / "swinventory" / package / "__init__.py").touch()
        shutil.copy(ROOT / "src" / "swinventory" / "common" / "hardware.py", app / "swinventory" / "common")
        (app / "swinventory" / "agent" / "containers-helper.sh").write_text(f"# {version}\n{HELPER}", encoding="utf-8")
        (app / "__main__.py").write_text(f"# {version}\n{AGENT_MAIN}", encoding="utf-8")
        zipapp.create_archive(app, app.parent / "swinventory-agent.pyz")
        built.append(app.parent / "swinventory-agent.pyz")
    return built


class Box:
    """설치 대상 서버 하나. root 아래에 실제와 같은 경로가 있다."""

    def __init__(self, path: Path, agents):
        self.path, self.root, self.bin = path, path / "root", path / "bin"
        self.installed, self.new = agents
        self.bin.mkdir()
        for name, body in FAKES.items():
            (self.bin / name).write_text(f"#!/bin/sh\n{body.strip()}\n", encoding="utf-8")
            (self.bin / name).chmod(0o755)
        (path / "accounts").touch()
        (path / "timers").mkdir()
        (path / "failed").mkdir()
        for folder in ("run/systemd/system", "etc/systemd/system", "usr/local/lib", "var/lib", "var/run", "sys/class/dmi/id"):
            (self.root / folder).mkdir(parents=True)
        text = re.sub(r"^([A-Z_]+)=/", r"\1=ROOT/", SCRIPT.read_text(encoding="utf-8"), flags=re.M)
        assert not re.findall(r"(?<!\w)/(?:usr/local/lib|etc|var|run|sys)/", text)      # 이 컴퓨터의 파일을 건드리지 않는다
        self.script = path / "install.sh"
        self.script.write_text(text.replace("=ROOT/", f"={self.root}/"), encoding="utf-8")
        self.agent = self.root / "usr/local/lib/swinventory/swinventory-agent.pyz"
        self.conf, self.state, self.units = self.root / "etc/swinventory", self.root / "var/lib/swinventory", self.root / "etc/systemd/system"
        self.helper = self.root / "var/lib/swinventory-helper"
        self.dmi = self.root / "sys/class/dmi/id/product_serial"

    def run(self, *args, shell=("/bin/sh",), stdin=None, **env):
        return subprocess.run([*shell, str(self.script), *map(str, args)], capture_output=True, text=True, input=stdin, timeout=HANG, cwd=self.path,
                              env={"PATH": f"{self.bin}:{Path(sys.base_prefix) / 'bin'}:{SYSTEM_PATH}", "BOX": str(self.path), **env})

    def file(self, name: str, text: str) -> Path:
        (self.path / name).write_text(text, encoding="utf-8")
        return self.path / name

    def install(self, *args, **env):
        """처음 설치하는 명령. 토큰은 여러 서버가 함께 쓰는 등록 토큰이다."""
        return self.run("--pyz", self.new, "--server-url", URL, "--token-file", self.file("enroll-token", ENROLL_TOKEN + "\n"), *args, **env)

    def existing(self, token=HOST_TOKEN, interval="hourly", **settings):
        """관리자가 설정을 바꿔 쓰고 있는 서버."""
        for folder, mode in ((self.agent.parent, 0o755), (self.conf, 0o750), (self.state, 0o750)):
            folder.mkdir()
            folder.chmod(mode)
        shutil.copy(self.installed, self.agent)
        self.agent.chmod(0o755)
        config = {"server_url": URL, "token_file": str(self.conf / "token"), "spool_path": str(self.state / "spool.db"), **settings}
        (self.conf / "agent.json").write_text(json.dumps(config), encoding="utf-8")
        (self.conf / "token").write_text(token + "\n", encoding="utf-8")
        (self.units / "swinventory.service").write_text(f"[Service]\nExecStart=/usr/bin/python3 {self.agent} collect\n", encoding="utf-8")
        (self.units / "swinventory.timer").write_text(f"[Timer]\nOnCalendar={interval}\n", encoding="utf-8")
        (self.path / "timers" / "swinventory.timer").touch()
        (self.path / "accounts").write_text("swinventory\n", encoding="utf-8")
        return config

    def config(self) -> dict:
        return json.loads((self.conf / "agent.json").read_text(encoding="utf-8"))

    def token(self) -> str:
        return (self.conf / "token").read_text(encoding="utf-8")

    def tree(self) -> dict:
        return {str(p.relative_to(self.root)): (oct(p.stat().st_mode), p.read_bytes() if p.is_file() else None) for p in self.root.rglob("*")}

    def units_in(self, state: str) -> set:
        """systemd 가 기억하는 유닛. state 는 timers(켜진 타이머)나 failed(마지막 실행이 실패한 유닛)."""
        return {unit.name for unit in (self.path / state).iterdir()}

    def log(self, name: str) -> list:
        path = self.path / name
        lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        return [json.loads(line) for line in lines] if name == "agent.log" else lines

    def calls(self, command: str) -> list[dict]:
        return [call for call in self.log("agent.log") if call["argv"][1] == command]


@pytest.fixture
def box(tmp_path, agents):
    return Box(tmp_path, agents)


# --- 처음 설치 -------------------------------------------------------------------

# Debian·Ubuntu 의 busybox 는 PATH 보다 제 안의 명령(id, stat, chown, nologin 등)을 먼저 쓴다. 함수는 그보다 앞서므로 대역을 함수로 부른다
BUSYBOX = ("busybox", "sh", "-c", "; ".join([*(f'{name}() {{ "$BOX/bin/{name}" "$@"; }}' for name in FAKES if name.isidentifier()), '. "$0"']))
SHELLS = [shell for shell in (("/bin/sh",), ("bash", "--posix"), BUSYBOX) if shutil.which(shell[0])]


@pytest.mark.parametrize("shell", SHELLS, ids=lambda shell: Path(shell[0]).name)
def test_first_install_stores_the_issued_token_and_starts_collecting(box, shell):
    r = box.install("--interval", "*:0/30", shell=shell)
    assert r.returncode == 0, r.stderr
    assert box.agent.read_bytes() == box.new.read_bytes() and box.token() == HOST_TOKEN + "\n"
    assert box.config() == {"server_url": URL, "token_file": str(box.conf / "token"), "spool_path": str(box.state / "spool.db")}
    enroll, = box.calls("enroll")
    assert enroll["stdin"] == ENROLL_TOKEN + "\n" and enroll["cwd"] == "/"
    stage = Path(enroll["argv"][0]).parent                            # 토큰과 인증서 키가 있는 준비 폴더는 수집 계정의 그룹까지만 읽는다
    assert enroll["modes"] == ["0o40750", "0o100644", "0o100644"] and f"chgrp swinventory {stage}" in box.log("owners") and not stage.exists()
    collect, = box.calls("collect")
    assert collect["argv"][0] == str(box.agent) and "--require-delivery" in collect["argv"]
    assert collect["config"] == box.config() and collect["token"] == HOST_TOKEN + "\n"
    assert box.log("runuser") == ["swinventory"]                      # 등록은 수집 계정으로, 첫 수집은 정기 수집과 같은 유닛으로 한다
    timer = (box.units / "swinventory.timer").read_text(encoding="utf-8").splitlines()
    assert {"OnCalendar=*:0/30", "RandomizedDelaySec=10min", "Persistent=true"} <= set(timer)      # 서버들이 한꺼번에 보내지 않고, 꺼져 있던 동안의 것은 켜질 때 수집한다
    assert "Fri 2026-12-25 02:00:00 UTC" in r.stdout and "collect 의 안내" in r.stdout + r.stderr


def test_the_enrollment_token_is_not_left_on_the_server(box):
    r = box.install()
    assert r.returncode == 0, r.stderr
    left = [name for name, (_, content) in box.tree().items() if content and ENROLL_TOKEN.encode() in content]
    assert left == [] and not list((box.root / "run").glob("swinventory*"))
    assert not any(ENROLL_TOKEN in line for name in ("install", "owners", "runuser", "systemctl") for line in box.log(name))
    assert ENROLL_TOKEN not in json.dumps([call["argv"] for call in box.log("agent.log")]) + r.stdout + r.stderr
    assert str(box.path / "enroll-token") not in r.stderr and "파일을 지우세요" in r.stdout


@pytest.mark.parametrize("umask", ["000", "077"])
def test_installed_files_are_private_to_root_and_the_account(box, umask):
    shell = ("/bin/sh", "-c", f'umask {umask}; exec /bin/sh "$0" "$@"')
    assert box.install("--ca-file", box.file("ca", "CA"), "--client-cert", box.file("cert", "CERT"), "--client-key", box.file("key", "KEY"),
                       shell=shell).returncode == 0
    assert box.calls("enroll")[0]["modes"] == ["0o40750", "0o100644", "0o100644"]
    modes = {name: mode for name, (mode, _) in box.tree().items()}
    assert [modes[f"etc/swinventory/{name}"] for name in ("token", "agent.json", "client.key", "client.pem")] == ["0o100640"] * 4
    assert modes["etc/swinventory"] == "0o40750" and modes["var/lib/swinventory"] == "0o40750" and modes["usr/local/lib/swinventory"] == "0o40755"
    assert f"chgrp swinventory {box.conf}" in box.log("owners")
    for line in box.log("install"):
        assert "-o root" in line or line.endswith("var/lib/swinventory"), line
        assert "-g swinventory" in line or "/etc/swinventory" not in line, line
    assert not [name for name in box.tree() if name.endswith(".new")]


def test_the_unit_can_read_projects_in_home_folders_but_not_write_there(box):
    assert box.install().returncode == 0
    unit = (box.units / "swinventory.service").read_text(encoding="utf-8").splitlines()
    assert "ProtectHome=read-only" in unit
    assert {"User=swinventory", "NoNewPrivileges=true", "CapabilityBoundingSet=", "PrivateTmp=true", "PrivateDevices=true", "ProtectSystem=strict",
            f"ReadWritePaths={box.state}", "ProtectKernelTunables=true", "ProtectKernelModules=true", "ProtectControlGroups=true", "TimeoutStartSec=300",
            "LimitDATA=1G", "UMask=0077"} <= set(unit)


def test_without_systemd_the_first_collection_runs_as_the_account(box):
    (box.root / "run/systemd/system").rmdir()
    r = box.install()
    assert r.returncode == 0, r.stderr
    assert box.log("runuser") == ["swinventory", "swinventory"] and "--require-delivery" in box.calls("collect")[0]["argv"]
    assert box.log("systemctl") == [] and not list(box.units.iterdir()) and "cron" in r.stderr
    r = box.run("--pyz", box.new, "--no-systemd")
    assert r.returncode == 0 and "cron" not in r.stderr


@pytest.mark.parametrize("options", [[], ["--no-systemd"]])
def test_without_a_timer_the_container_lookup_has_to_be_scheduled_too(box, options):
    """에이전트는 세 시간 넘게 갱신되지 않은 조회 결과를 오류로 본다."""
    if not options:
        (box.root / "run/systemd/system").rmdir()
    r = box.install("--containers", *options, FAKE_HELPER="1")
    assert r.returncode == 0 and "WARN: 조회하지 못한 컨테이너 런타임" in r.stderr, r.stderr      # 런타임이 멈춰 있어도 설치는 끝난다
    assert (box.helper / "collection_status.txt").exists()
    assert f"/bin/sh {box.agent.parent}/containers-helper.sh {box.helper}" in r.stderr
    assert "containers-helper.sh" not in box.run("--pyz", box.new, "--no-containers", *options).stderr


# --- 토큰 ----------------------------------------------------------------------

@pytest.mark.parametrize("give", ["file", "stdin", "environment", "argument"])
def test_every_way_of_giving_the_token_reaches_enrollment(box, give):
    args, options = {"file": (["--token-file", box.file("t", f"\ufeff{ENROLL_TOKEN}\r\n")], {}), "stdin": (["--token-stdin"], {"stdin": f" {ENROLL_TOKEN} \n"}),
                     "environment": ([], {"SWINV_TOKEN": ENROLL_TOKEN}), "argument": (["--token", ENROLL_TOKEN], {})}[give]
    r = box.run("--pyz", box.new, "--server-url", URL, *args, **options)
    assert r.returncode == 0, r.stderr
    assert box.calls("enroll")[0]["stdin"] == ENROLL_TOKEN + "\n"


@pytest.mark.parametrize("text", ["", "\n", "old-token\nnew-token\n", "토큰", "two words"])
def test_a_malformed_token_is_reported_before_anything_changes(box, text):
    box.existing()
    before = box.tree()
    r = box.run("--pyz", box.new, "--token-file", box.file("t", text))
    assert r.returncode == 2 and "토큰" in r.stderr and box.tree() == before and box.log("agent.log") == []


def test_the_first_install_needs_a_token_and_a_server(box):
    before = box.tree()
    r = box.run("--pyz", box.new, "--server-url", URL)
    assert r.returncode == 2 and "--token-file" in r.stderr
    r = box.run("--pyz", box.new, "--token", "t")
    assert r.returncode == 2 and "--server-url" in r.stderr and box.tree() == before


def test_environment_settings_of_the_shell_do_not_reach_the_agent(box):
    """타이머에는 없는 값이라, 여기서만 되고 정기 수집은 안 되는 일이 생긴다."""
    r = box.install(SWINV_SERVER_URL="https://other.example.com", SWINV_CA_FILE="/nowhere", SWINV_TOKEN="other")
    assert r.returncode == 0 and all(call["env"] == [] for call in box.log("agent.log")) and len(box.log("agent.log")) == 2


def test_the_stored_token_file_can_be_given_again(box):
    box.existing()
    r = box.run("--pyz", box.new, "--server-url", URL, "--token-file", box.conf / "token")
    assert r.returncode == 0, r.stderr
    assert box.token() == HOST_TOKEN + "\n" and box.agent.read_bytes() == box.new.read_bytes()


def test_a_stored_enrollment_token_is_exchanged_on_upgrade(box):
    """등록 토큰을 그대로 저장하던 때 설치한 서버."""
    box.existing(token=ENROLL_TOKEN)
    assert box.run("--pyz", box.new).returncode == 0
    enroll, = box.calls("enroll")
    assert enroll["stdin"] == enroll["token"] == ENROLL_TOKEN + "\n" and box.token() == HOST_TOKEN + "\n"


def test_a_valid_stored_token_and_its_place_are_kept(box):
    keys = box.path / "keys"
    keys.mkdir()
    (keys / "token").write_text(HOST_TOKEN + "\n")
    config = box.existing(token="unused", token_file=str(keys / "token"))
    assert box.install().returncode == 0
    enroll, = box.calls("enroll")
    assert enroll["token"] == HOST_TOKEN + "\n" and enroll["stdin"] == ENROLL_TOKEN + "\n"
    assert box.config() == config and box.token() == "unused\n"


def test_a_token_written_in_the_settings_moves_to_the_token_file_when_replaced(box):
    config = box.existing()
    config.pop("token_file")
    (box.conf / "agent.json").write_text(json.dumps({**config, "token": ENROLL_TOKEN}))
    assert box.run("--pyz", box.new).returncode == 0
    assert box.calls("enroll")[0]["stdin"] == ENROLL_TOKEN + "\n"
    assert "token" not in box.config() and box.config()["token_file"] == str(box.conf / "token") and box.token() == HOST_TOKEN + "\n"


def test_the_stored_token_survives_a_deleted_settings_file(box):
    """깨진 설정 파일은 지우고 다시 실행하라고 안내한다."""
    box.existing()
    (box.conf / "agent.json").unlink()
    assert box.run("--pyz", box.new, "--server-url", URL).returncode == 0
    assert box.config()["token_file"] == str(box.conf / "token") and box.token() == HOST_TOKEN + "\n"


def test_a_damaged_stored_token_asks_for_a_new_one(box):
    box.existing(token="half\nwritten")
    r = box.run("--pyz", box.new)
    assert r.returncode == 2 and "--token-file" in r.stderr
    assert box.install().returncode == 0
    assert box.calls("enroll")[0]["token"] is None and box.token() == HOST_TOKEN + "\n"


def test_no_enroll_stores_the_given_token_without_asking_the_server(box):
    r = box.install("--no-enroll")
    assert r.returncode == 0, r.stderr
    assert box.calls("enroll") == [] and box.token() == ENROLL_TOKEN + "\n" and "파일을 지우세요" not in r.stdout


def test_no_enroll_upgrades_with_the_stored_token(box):
    box.existing()
    assert box.run("--pyz", box.new, "--no-enroll").returncode == 0
    assert box.calls("enroll") == [] and box.token() == HOST_TOKEN + "\n" and box.agent.read_bytes() == box.new.read_bytes()


@pytest.mark.parametrize("agent_code,code", [(2, 2), (3, 3), (4, 4), (6, 6), (1, 1), (126, 1)])
def test_a_failed_enrollment_leaves_the_running_agent_alone(box, agent_code, code):
    box.existing(ca_file="/etc/ssl/corp.pem")
    before = box.tree()
    r = box.install("--interval", "daily", "--ca-file", box.file("ca", "NEW CA"), FAKE_ENROLL=str(agent_code))
    assert r.returncode == code and box.tree() == before
    assert "enroll 의 안내" in r.stderr and "바꾸지 않았습니다" in r.stderr       # 이유는 에이전트가 말한다
    assert box.calls("collect") == [] and box.log("systemctl") == []


def test_enrollment_uses_the_new_certificates_before_they_are_installed(box):
    box.existing(ca_file=str(box.conf / "ca.pem"), client_cert=str(box.conf / "client.pem"), client_key=str(box.conf / "client.key"))
    for name in ("ca.pem", "client.pem", "client.key"):
        (box.conf / name).write_text("OLD")
    r = box.install("--ca-file", box.file("ca", "NEW CA"), "--client-cert", box.file("cert", "NEW CERT"), "--client-key", box.file("key", "NEW KEY"))
    assert r.returncode == 0, r.stderr
    enroll, collect = box.log("agent.log")
    assert (enroll["ca"], enroll["key"]) == (collect["ca"], collect["key"]) == ("NEW CA", "NEW KEY")
    assert collect["config"]["ca_file"] == str(box.conf / "ca.pem") and (box.conf / "client.pem").read_text() == "NEW CERT"


# --- 다시 설치 ------------------------------------------------------------------

CUSTOM = {"ca_file": "/etc/pki/corp.pem", "client_cert": "/etc/pki/agent.pem", "client_key": "/etc/pki/agent.key", "project_scan_roots": ["/srv"],
          "timeout": 90, "spool_max_items": 1000}


def test_an_upgrade_changes_only_the_agent(box):
    config = box.existing(interval="*-*-* 02:00:00", **CUSTOM)
    (box.conf / "dmi_serial").write_text("ABC-123\n")
    (box.conf / "ca.pem").write_text("관리자가 설정에서 뺀 CA")
    r = box.run("--pyz", box.new)
    assert r.returncode == 0, r.stderr
    assert box.config() == config and box.token() == HOST_TOKEN + "\n" and box.agent.read_bytes() == box.new.read_bytes()
    assert (box.conf / "dmi_serial").read_text() == "ABC-123\n"
    assert "OnCalendar=*-*-* 02:00:00\n" in (box.units / "swinventory.timer").read_text(encoding="utf-8")


def test_given_settings_replace_only_themselves(box):
    config = box.existing(**CUSTOM)
    other = "https://other.example.com"
    r = box.run("--pyz", box.new, "--server-url", other, "--ca-file", box.file("ca", "CA"), "--interval", "daily")
    assert r.returncode == 0, r.stderr
    assert box.config() == {**config, "server_url": other, "ca_file": str(box.conf / "ca.pem")}
    assert "OnCalendar=daily\n" in (box.units / "swinventory.timer").read_text(encoding="utf-8")


def test_a_server_address_replaces_the_file_output(box):
    config = box.existing()
    config.pop("server_url")
    (box.conf / "agent.json").write_text(json.dumps({**config, "json_dir": "/tmp/out"}))
    assert box.run("--pyz", box.new).returncode == 2
    assert box.run("--pyz", box.new, "--server-url", URL).returncode == 0
    assert "json_dir" not in box.config() and box.config()["server_url"] == URL


@pytest.mark.parametrize("text", ["{broken", "[]", ""])
def test_a_broken_settings_file_is_reported_and_kept(box, text):
    box.existing()
    (box.conf / "agent.json").write_text(text)
    before = box.tree()
    r = box.install()
    assert r.returncode == 2 and str(box.conf / "agent.json") in r.stderr and "Traceback" not in r.stderr and box.tree() == before


@pytest.mark.parametrize("args,expected", [
    (["--server-url", "http://inventory.example.com"], "https://"), (["--server-url", "inventory.example.com"], "https://"),
    (["--client-cert", "/dev/null"], "--client-key"), (["--ca-file", "/nowhere/ca.pem"], "--ca-file"), (["--pyz", "/nowhere/agent.pyz"], "--pyz"),
    (["--token-file", "/nowhere/token"], "--token-file"), (["--token-file", "/dev/null"], "비어 있습니다"), (["--dmi-serial-file", "/nowhere/serial"], "--dmi-serial-file"),
    (["--agent-url", "https://x.example.com/a", "--sha256", GOOD], "--pyz"), (["--purge"], "--uninstall"),
    (["--interval"], "--interval"), (["--sha256", ""], "--sha256"), (["--colour", "red"], "--colour"), (["--pyz", "/dev/null"], "/dev/null"),
])
def test_argument_errors_are_explained_before_anything_changes(box, args, expected):
    box.existing()
    before = box.tree()
    r = box.install(*args)
    assert r.returncode == 2 and expected in r.stderr and box.tree() == before and box.log("agent.log") == []


def test_error_messages_do_not_end_with_the_exit_code(box):
    r = box.run("--colour")
    assert r.returncode == 2 and r.stderr.strip().endswith("--colour")


def test_plain_http_is_allowed_only_for_the_address_it_was_asked_for(box):
    lab = "http://lab.example.com"
    assert box.install("--server-url", lab, "--allow-insecure-http").returncode == 0
    assert box.config()["allow_insecure_http"] is True and box.config()["server_url"] == lab
    assert box.run("--pyz", box.new).returncode == 0
    assert box.run("--pyz", box.new, "--server-url", "http://other.example.com").returncode == 2
    assert box.config()["server_url"] == lab
    assert box.run("--pyz", box.new, "--server-url", URL).returncode == 0
    assert box.config()["server_url"] == URL and "allow_insecure_http" not in box.config()


def test_only_the_agent_next_to_the_script_is_used_by_default(box):
    """설치 스크립트는 에이전트의 코드를 root 로 읽는다. /tmp 처럼 누구나 쓰는 폴더에서 실행해도 남이 둔 파일을 쓰지 않는다."""
    box.existing()
    before = box.tree()
    release = box.path / "opt/swinventory/release"
    release.mkdir(parents=True)
    box.script = Path(shutil.copy(box.script, release))
    for folder in (box.path, box.path / "opt/dist"):      # 실행한 폴더와 스크립트의 두 단계 위
        folder.mkdir(exist_ok=True)
        shutil.copy(box.new, folder / "swinventory-agent.pyz")
    r = box.run()
    assert r.returncode == 2 and f"{release}/swinventory-agent.pyz" in r.stderr and "--pyz" in r.stderr and box.tree() == before
    shutil.copy(box.new, release / "swinventory-agent.pyz")
    assert box.run().returncode == 0 and box.agent.read_bytes() == box.new.read_bytes()


@pytest.mark.parametrize("sha,code", [("0" * 64, 1), (None, 0)])
def test_the_hash_given_with_a_local_file_is_checked(box, sha, code):
    box.existing()
    before = box.tree()
    r = box.install("--sha256", sha or hashlib.sha256(box.new.read_bytes()).hexdigest())
    assert r.returncode == code, r.stderr
    if code:
        assert "SHA-256 이 다릅니다" in r.stderr and box.tree() == before and box.log("agent.log") == []


def test_the_downloaded_agent_is_installed_only_when_its_hash_matches(box, server):
    box.existing()
    before = box.tree()
    r = box.run("--agent-url", f"{server}/agent.pyz", "--sha256", "0" * 64, "--allow-insecure-http")
    assert r.returncode == 1 and box.tree() == before


def test_an_upgrade_downloads_with_the_stored_ca(box, listen):
    if shutil.which("openssl") is None:
        pytest.skip("openssl 이 필요하다")
    cert = box.path / "server.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", cert, "-out", box.path / "ca.pem"], check=True, capture_output=True)
    cert.write_text(cert.read_text() + (box.path / "ca.pem").read_text())
    port = listen(cert)
    box.existing(ca_file=str(box.path / "ca.pem"))
    r = box.run("--agent-url", f"https://localhost:{port}/agent.pyz", "--sha256", GOOD)
    assert r.returncode == 2 and "손상된 파일" in r.stderr, r.stderr      # 내려받아 해시까지 맞았다. 시험용 내용이라 에이전트는 아니다


def test_an_old_interpreter_is_reported_before_anything_changes(box):
    python = box.file("old-python", f"""#!/bin/sh
exec {Path(sys.base_prefix) / 'bin' / 'python3'} -c 'import sys; sys.version_info = (3, 6, 15); exec(sys.argv[1])' "$3"
""")
    python.chmod(0o755)
    before = box.tree()
    r = box.install("--python", python)
    assert r.returncode == 1 and "3.6" in r.stderr and "3.9" in r.stderr and box.tree() == before
    r = box.install("--python", "python-that-is-not-there")
    assert r.returncode == 1 and "python-that-is-not-there" in r.stderr and box.tree() == before


def test_account_and_interpreter_chosen_before_are_kept(box):
    python = box.bin / "python3.99"
    python.symlink_to(Path(sys.base_prefix) / "bin" / "python3")
    assert box.install("--user", "collector", "--python", "bin/python3.99").returncode == 0
    (box.path / "state-owner").write_text("collector\n")
    assert box.run("--pyz", box.new).returncode == 0
    unit = (box.units / "swinventory.service").read_text(encoding="utf-8")
    assert "User=collector\n" in unit and f"ExecStart={python} " in unit and set(box.log("runuser")) == {"collector"}
    assert box.log("accounts") == ["collector"]
    python.unlink()
    assert box.run("--pyz", box.new).returncode == 0 and str(python) not in (box.units / "swinventory.service").read_text(encoding="utf-8")


def test_changing_the_account_hands_over_the_files(box):
    box.existing()
    (box.path / "state-owner").write_text("swinventory\n")
    assert box.run("--pyz", box.new).returncode == 0
    assert not [line for line in box.log("owners") if str(box.state) in line]
    for name in ("install", "owners"):
        (box.path / name).unlink()
    assert box.run("--pyz", box.new, "--user", "collector", FAKE_INSTALL="3").returncode == 1
    changed = [line for name in ("install", "owners") for line in box.log(name) if line.endswith((str(box.conf), str(box.state)))]
    assert changed == []                                                # 갱신에 실패했으면 쓰던 계정이 설정을 계속 읽는다
    assert box.run("--pyz", box.new, "--user", "collector").returncode == 0
    assert f"chown -hR collector:collector {box.state}" in box.log("owners") and f"chgrp -hR collector {box.conf}" in box.log("owners")


def test_a_new_account_registers_with_the_stored_certificates(box):
    """설정 폴더는 교체할 때까지 옛 계정에만 열려 있다. 새 계정으로 등록하는 동안에는 폴더를 숨겨 그 상태를 흉내 낸다."""
    stored = {key: str(box.conf / name) for key, name in (("ca_file", "ca.pem"), ("client_cert", "client.pem"), ("client_key", "client.key"))}
    box.existing(**stored)
    for path in stored.values():
        Path(path).write_text(f"{Path(path).name} 의 내용", encoding="utf-8")
    runuser = (box.bin / "runuser").read_text(encoding="utf-8")
    (box.bin / "runuser").write_text(runuser.replace('exec "$@"', f'mv {box.conf} {box.conf}.closed\n"$@"; status=$?\nmv {box.conf}.closed {box.conf}; exit $status'), encoding="utf-8")
    r = box.run("--pyz", box.new, "--user", "collector")
    assert r.returncode == 0, r.stderr
    [enroll] = box.calls("enroll")
    assert (enroll["ca"], enroll["key"]) == ("ca.pem 의 내용", "client.key 의 내용") and Path(enroll["config"]["client_cert"]).name == "client.pem"
    assert {key: box.config()[key] for key in stored} == stored and Path(stored["client_key"]).read_text(encoding="utf-8") == "client.key 의 내용"


@pytest.mark.parametrize("nth", range(1, 8))
def test_a_full_disk_leaves_the_running_agent_alone(box, nth):
    """폴더나 파일을 놓는 명령이 몇 번째에서 실패해도 같다. 이 설치에서는 여섯 번 부른다."""
    box.existing()
    before = box.tree()
    r = box.install("--ca-file", box.file("ca", "CA"), FAKE_INSTALL=str(nth))
    if nth == 7:
        assert r.returncode == 0 and len(box.log("install")) == 6
    else:
        assert r.returncode == 1 and "바꾸지 않았습니다" in r.stderr and box.tree() == before


def test_unexpected_failures_do_not_borrow_a_documented_exit_code(box):
    r = box.install(FAKE_USERADD="4")                    # useradd 의 4 는 "이미 있는 UID", 이 스크립트의 4 는 "이미 등록된 서버"다
    assert r.returncode == 1 and "마치지 못했습니다" in r.stderr and not box.agent.exists()


def test_a_failure_after_the_replacement_does_not_claim_that_nothing_changed(box):
    box.existing()
    (box.bin / "systemctl").write_text('#!/bin/sh\n[ "$1" != enable ] || { echo "Failed to enable unit: Access denied" >&2; exit 1; }\n')
    r = box.run("--pyz", box.new)
    assert r.returncode == 1 and box.agent.read_bytes() == box.new.read_bytes()
    assert "마치지 못했습니다" in r.stderr and "바꾸지 않았습니다" not in r.stderr, r.stderr


def test_an_interrupted_install_removes_its_temporary_copies(box, server):
    marker = box.path / "waiting"
    (box.bin / "runuser").write_text(f'#!/bin/sh\ntouch {marker}\nexec sleep 30\n')
    inherited = signal.signal(signal.SIGHUP, signal.SIG_DFL)   # nohup 으로 시험을 돌리면 "무시" 가 자식에게 넘어가고, 셸은 그것을 trap 으로 바꾸지 못한다
    process = subprocess.Popen(["/bin/sh", str(box.script), "--pyz", str(box.new), "--server-url", URL, "--token", ENROLL_TOKEN], start_new_session=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={"PATH": f"{box.bin}:{SYSTEM_PATH}", "BOX": str(box.path)})
    signal.signal(signal.SIGHUP, inherited)
    try:
        while not marker.exists():
            assert process.poll() is None
            time.sleep(0.02)
        assert list((box.root / "run").glob("swinventory.*"))
        os.killpg(process.pid, signal.SIGHUP)            # SSH 연결이 끊겼을 때
        process.communicate(timeout=HANG)
    finally:
        process.poll() is None and os.killpg(process.pid, signal.SIGKILL)
    assert process.returncode == 1 and not list((box.root / "run").glob("swinventory.*")) and not box.agent.exists()


def test_a_closed_output_does_not_leave_the_token_behind(box):
    """`| head` 나 끊긴 SSH 처럼 출력을 받던 쪽이 먼저 사라졌다. dash 는 SIGPIPE 에 EXIT 트랩을 실행하지 않고 끝난다."""
    box.existing()
    box.run("--pyz", box.new, shell=("/bin/sh", "-c", '/bin/sh "$0" "$@" 2>&1 | head -n 1'))
    assert box.log("runuser") and not list((box.root / "run").glob("swinventory.*"))


def test_a_signal_during_the_replacement_does_not_leave_a_mixed_install(box):
    box.existing()
    (box.bin / "mv").write_text(f'#!/bin/sh\n/usr/bin/mv "$@"\n[ -e {box.path}/hung-up ] || {{ : > {box.path}/hung-up; kill -HUP $PPID; }}\n')
    (box.bin / "mv").chmod(0o755)
    r = box.run("--pyz", box.new, "--interval", "*:0/30", "--server-url", "https://other.example.com")
    assert r.returncode == 0 and (box.path / "hung-up").exists(), r.stderr
    assert box.agent.read_bytes() == box.new.read_bytes() and box.config()["server_url"] == "https://other.example.com"
    assert "OnCalendar=*:0/30\n" in (box.units / "swinventory.timer").read_text(encoding="utf-8")


def test_the_first_collection_can_be_interrupted(box):
    """교체하는 동안만 신호를 미룬다. 그 뒤의 첫 수집은 몇 분 걸릴 수 있다."""
    box.existing()
    systemctl = (box.bin / "systemctl").read_text(encoding="utf-8")
    (box.bin / "systemctl").write_text(systemctl.replace("  start)", "  start) kill -TERM $PPID ;;\n  started)"), encoding="utf-8")
    r = box.run("--pyz", box.new)
    assert r.returncode == 1 and box.agent.read_bytes() == box.new.read_bytes()
    assert "마치지 못했습니다" in r.stderr and "바꾸지 않았습니다" not in r.stderr, r.stderr


# --- 정기 수집 -------------------------------------------------------------------

@pytest.mark.parametrize("interval", ["1h", "30min", "2020-01-01", "hourly\nOnCalendar=daily"])
def test_an_interval_that_never_runs_is_rejected_with_examples(box, interval):
    box.existing()
    before = box.tree()
    r = box.install("--interval", interval)
    assert r.returncode == 2 and box.tree() == before and box.log("agent.log") == []
    assert all(example in r.stderr for example in (interval, "hourly", "*:0/30", "*-*-* 02:00:00"))


def test_a_server_whose_timer_never_ran_is_asked_for_an_interval(box):
    """예전 설치 스크립트는 systemd 가 모르는 주기도 받아들였다. 갱신하는 사람은 주기를 적은 적이 없다."""
    box.existing(interval="1h")
    before = box.tree()
    r = box.run("--pyz", box.new)
    assert r.returncode == 2 and box.tree() == before and "이 주기로는 수집이 돌지 않습니다: 1h. --interval 에" in r.stderr, r.stderr
    assert box.run("--pyz", box.new, "--interval", "hourly").returncode == 0
    assert "OnCalendar=hourly\n" in (box.units / "swinventory.timer").read_text(encoding="utf-8")


def test_an_upgrade_keeps_every_schedule_of_the_timer(box):
    """systemd 는 OnCalendar 를 여러 줄 받는다. 하루 두 번 돌게 고친 서버도 주기를 다시 적지 않고 갱신한다."""
    box.existing(interval="*-*-* 02:00:00\nOnCalendar=*:0/30")
    r = box.run("--pyz", box.new)
    assert r.returncode == 0, r.stderr
    assert "OnCalendar=*-*-* 02:00:00\nOnCalendar=*:0/30\n" in (box.units / "swinventory.timer").read_text(encoding="utf-8")


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="systemd-analyze 가 필요하다")
@pytest.mark.parametrize("interval,code", [("1h", 2), ("30min", 2), ("2020-01-01", 2), ("hourly", 0), ("*:0/30", 0), ("*-*-* 02:00:00", 0), ("Mon..Fri 09:00", 0)])
def test_intervals_are_judged_by_systemd(box, interval, code):
    (box.bin / "systemd-analyze").unlink()
    r = box.install("--interval", interval)
    assert r.returncode == code, r.stderr


def test_an_old_systemd_judges_the_interval_only_after_the_timer_is_enabled(box):
    (box.bin / "systemd-analyze").write_text("#!/bin/sh\necho 'Unknown operation calendar.' >&2\nexit 1\n")
    assert box.install("--interval", "Mon *-*-* 03:00:00").returncode == 0
    assert "OnCalendar=Mon *-*-* 03:00:00\n" in (box.units / "swinventory.timer").read_text(encoding="utf-8")


def test_a_timer_without_a_next_run_is_a_failure(box):
    r = box.install(FAKE_NEXT="")
    assert r.returncode == 1 and "swinventory.timer" in r.stderr


def test_an_upgrade_replaces_files_only_while_no_collection_is_running(box):
    box.existing()
    assert box.run("--pyz", box.new).returncode == 0
    steps = box.log("systemctl")
    assert steps.index("stop swinventory.service") < steps.index("daemon-reload") < steps.index("start swinventory.service")
    assert (box.path / "stopped-agent").read_bytes() == box.installed.read_bytes()


@pytest.mark.parametrize("agent_code,code,expected", [
    (1, 1, "종료 코드 1"), (2, 2, "설정"), (3, 1, "종료 코드 3"), (4, 4, "거절"), (5, 3, "보관"), (6, 6, "토큰"),
])
@pytest.mark.parametrize("systemd", [True, False])
def test_the_first_collection_decides_the_exit_code(box, agent_code, code, expected, systemd):
    r = box.install(*([] if systemd else ["--no-systemd"]), FAKE_COLLECT=str(agent_code))
    assert r.returncode == code and expected in r.stderr and "설치는 끝났지만" in r.stderr
    assert "collect 의 안내" in r.stdout + r.stderr and box.agent.exists()
    assert ("Job for" in r.stderr) == (systemd and agent_code != 5)       # 서버가 잠시 내려가 보관한 것까지 유닛 실패로 남기지 않는다
    assert (box.units / "swinventory.timer").exists() == systemd


def test_a_collection_killed_by_a_signal_is_not_read_as_an_exit_code(box):
    r = box.install(FAKE_COLLECT="6", FAKE_MAIN_CODE="2")          # 신호 번호 6 을 "토큰 거부"로 읽지 않는다
    assert r.returncode == 1


# --- 컨테이너 헬퍼·시리얼 -----------------------------------------------------------

def crictl(box):
    (box.bin / "crictl").write_text("#!/bin/sh\n")
    (box.bin / "crictl").chmod(0o755)


def test_the_helper_comes_from_the_verified_agent_and_runs_before_the_first_collection(box):
    crictl(box)
    r = box.install()
    assert r.returncode == 0, r.stderr
    assert (box.agent.parent / "containers-helper.sh").read_text(encoding="utf-8").startswith("# new")
    steps = box.log("systemctl")
    assert steps.index("start swinventory-containers.service") < steps.index("start swinventory.service")
    assert (box.helper / "collection_status.txt").exists() and "런타임" not in r.stderr
    assert oct(box.helper.stat().st_mode) == "0o42750"              # setgid 가 없으면 헬퍼가 만든 파일을 에이전트가 읽지 못한다
    assert box.units_in("timers") == {"swinventory.timer", "swinventory-containers.timer"}
    assert "OnUnitActiveSec=15min\n" in (box.units / "swinventory-containers.timer").read_text(encoding="utf-8")
    unit = (box.units / "swinventory-containers.service").read_text(encoding="utf-8").splitlines()
    assert {"ProtectSystem=strict", "NoNewPrivileges=true", "RestrictAddressFamilies=AF_UNIX", f"ReadWritePaths={box.helper}", "TimeoutStartSec=300"} <= set(unit)


def test_a_helper_that_missed_a_runtime_is_only_a_warning(box):
    crictl(box)
    r = box.install(FAKE_HELPER="1")
    assert r.returncode == 0 and "WARN" in r.stderr and "swinventory-containers" in r.stderr


def test_a_docker_client_without_a_local_daemon_is_not_a_container_host(box):
    (box.bin / "docker").write_text("#!/bin/sh\n")
    (box.bin / "docker").chmod(0o755)
    assert box.install().returncode == 0 and not box.helper.exists()
    os.mknod(box.root / "var/run/docker.sock", stat.S_IFSOCK | 0o600)
    assert box.run("--pyz", box.new).returncode == 0 and box.helper.exists()


def test_the_choice_about_containers_is_remembered(box):
    """업그레이드가 root 로 도는 헬퍼를 말없이 되살리거나, 런타임이 잠시 멈춰 있었다고 수집을 끝내면 안 된다."""
    crictl(box)
    assert box.install().returncode == 0 and box.helper.exists()
    for args in (["--no-containers"], []):
        assert box.run("--pyz", box.new, *args).returncode == 0
        assert not box.helper.exists() and not list(box.units.glob("swinventory-containers.*")) and not (box.agent.parent / "containers-helper.sh").exists()
        assert box.units_in("timers") == {"swinventory.timer"} and "stop swinventory-containers.service" in box.log("systemctl")
    (box.bin / "crictl").unlink()
    for args in (["--containers"], []):
        assert box.run("--pyz", box.new, *args).returncode == 0
        assert box.helper.exists() and len(list(box.units.glob("swinventory-containers.*"))) == 2 and len(box.units_in("timers")) == 2


def test_a_runtime_that_starts_during_the_install_waits_for_the_next_run(box):
    (box.bin / "runuser").write_text((box.bin / "runuser").read_text().replace("shift 3", 'printf "#!/bin/sh\\n" > "$BOX/bin/crictl"; chmod 755 "$BOX/bin/crictl"\nshift 3'))
    r = box.install()
    assert r.returncode == 0 and (box.bin / "crictl").exists() and not box.helper.exists(), r.stderr
    assert box.run("--pyz", box.new).returncode == 0 and box.helper.exists()


def test_the_serial_follows_the_firmware_unless_it_has_none(box):
    box.dmi.write_text("REAL-1\n")
    assert box.install().returncode == 0
    stored = box.conf / "dmi_serial"
    assert stored.read_text() == "REAL-1\n" and oct(stored.stat().st_mode) == "0o100640"
    assert box.run("--pyz", box.new, "--dmi-serial-file", box.file("serial", "LABEL-9\n")).returncode == 0
    box.dmi.write_text("To Be Filled By O.E.M.\n")                     # 자리표시자로 관리자가 넣은 값을 덮지 않는다
    assert box.run("--pyz", box.new).returncode == 0 and stored.read_text() == "LABEL-9\n"
    box.dmi.write_text("REAL-2\n")
    assert box.run("--pyz", box.new).returncode == 0 and stored.read_text() == "REAL-2\n"


# --- 계정 확인·제거 ----------------------------------------------------------------

@pytest.mark.parametrize("user,override,expected", [
    ("123", {}, "--user"),
    ("agent", {"FAKE_UID": "0"}, "비특권 계정"),
    ("agent", {"FAKE_GID": "0", "FAKE_GROUPS": "0"}, "전용 서비스 계정"),
    ("agent", {"FAKE_SHELL": "/bin/bash"}, "전용 서비스 계정"),
    ("www-data", {"FAKE_HOME": "/var/www"}, "전용 서비스 계정"),
    ("agent", {"FAKE_GROUPS": "991 993"}, "전용 서비스 계정"),
    ("agent", {"FAKE_MEMBERS": "another-user"}, "전용 서비스 계정"),
])
def test_install_requires_a_dedicated_service_account(box, user, override, expected):
    box.file("accounts", f"{user}\n")
    before = box.tree()
    r = box.install("--user", user, **override)
    assert r.returncode == 2 and expected in r.stderr and box.tree() == before, r.stderr


def test_a_new_account_that_comes_with_other_groups_is_not_used(box):
    r = box.install(FAKE_GROUPS="991 993")               # Debian 13 의 /etc/default/useradd 에 GROUPS=docker 가 있으면 새 계정마다 붙는다
    assert box.log("accounts") == ["swinventory"]
    assert r.returncode == 2 and "추가 그룹이 없고" in r.stderr and box.log("agent.log") == [] and not box.agent.exists(), r.stderr


def test_uninstall_stops_collection_and_keeps_settings_unless_purged(box):
    crictl(box)
    assert box.install(FAKE_COLLECT="1", FAKE_HELPER="1").returncode == 1 and box.units_in("failed") == {"swinventory.service", "swinventory-containers.service"}
    (box.path / "systemctl").unlink()
    r = box.run("--uninstall")
    assert r.returncode == 0, r.stderr
    assert not box.agent.parent.exists() and not box.helper.exists() and not list(box.units.iterdir())
    assert box.units_in("timers") == box.units_in("failed") == set()
    assert box.token() == HOST_TOKEN + "\n" and box.state.exists() and not (box.path / "deleted").exists()
    steps = box.log("systemctl")
    assert next(i for i, step in enumerate(steps) if step.startswith("stop ") and "swinventory.service" in step) < steps.index("daemon-reload")
    (box.path / "state-owner").write_text("swinventory\n")
    assert box.run("--uninstall", "--purge").returncode == 0
    assert not box.conf.exists() and not box.state.exists() and box.log("deleted") == ["swinventory"]


def test_a_removal_that_stopped_halfway_says_so_and_can_be_repeated(box):
    """수집 계정의 프로세스가 남아 있으면 userdel 이 거절한다."""
    assert box.install().returncode == 0
    userdel = (box.bin / "userdel").read_text(encoding="utf-8")
    (box.bin / "userdel").write_text("#!/bin/sh\necho 'userdel: user swinventory is currently used by process 814' >&2\nexit 8\n", encoding="utf-8")
    r = box.run("--uninstall", "--purge")
    assert r.returncode == 1 and "process 814" in r.stderr and "마치지 못했습니다" in r.stderr and "바꾸지 않았습니다" not in r.stderr, r.stderr
    (box.bin / "userdel").write_text(userdel, encoding="utf-8")
    assert box.run("--uninstall", "--purge").returncode == 0 and not box.conf.exists() and not box.state.exists()


def test_help_lists_the_options_and_exit_codes():
    r = run("--help")
    assert r.returncode == 0 and "종료 코드" in r.stdout and "#" not in r.stdout
    options = set(re.findall(r"^\s+(--[a-z-]+)\)", SCRIPT.read_text(encoding="utf-8"), re.M))
    assert len(options) > 15 and {option for option in options if option not in r.stdout} == set()
