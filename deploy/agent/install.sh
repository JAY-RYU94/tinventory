#!/bin/sh
# swinventory Linux 에이전트를 설치·갱신·제거합니다. root 로 실행합니다(수집은 전용 비특권 계정이 합니다).
#
#   처음 설치:          sudo sh install.sh --server-url https://inventory.example.com --token-file ./enroll-token --pyz ./swinventory-agent.pyz
#   서버에서 받아 설치: sudo sh install.sh --server-url URL --token-file ./enroll-token --agent-url URL/download/swinventory-agent.pyz --sha256 해시
#   에이전트만 갱신:    sudo sh install.sh --pyz ./swinventory-agent.pyz
#   제거:               sudo sh install.sh --uninstall [--purge]      (--purge 는 설정·토큰·보관 중인 스냅샷·계정까지 지웁니다)
#   받아서 확인만:      sh install.sh --download-only --agent-url URL --sha256 해시 [--out 파일]
#
# 토큰은 --token-file, --token-stdin, 환경변수 SWINV_TOKEN, --token(다른 사용자의 ps 에 보입니다) 가운데 하나로 줍니다.
# 받은 등록 토큰은 이 서버에만 쓸 수 있는 토큰으로 바꿔 저장하고, 등록 토큰은 남기지 않습니다.
# --no-enroll 은 서버에 묻지 않고 받은 토큰(없으면 저장된 토큰)을 그대로 씁니다.
#
# 다시 실행하면 지정한 것만 바꿉니다. 서버 주소·토큰·인증서와 아래의 선택은 생략하면 그대로입니다.
#   --ca-file F --client-cert F --client-key F   사설 CA 와 클라이언트 인증서(PEM)
#   --interval 표기                              수집 주기. systemd 의 OnCalendar 표기(처음에는 hourly)
#   --user 이름 --python 경로                    수집 계정(처음에는 swinventory)과 Python 3.9 이상의 인터프리터
#   --containers | --no-containers               컨테이너 수집(처음에는 crictl 이 있거나 Docker 가 돌고 있으면 켭니다)
#   --dmi-serial-file F                          장비 시리얼을 읽을 파일(펌웨어에 시리얼이 없는 장비)
#   --allow-insecure-http                        http:// 주소를 허용합니다(실험실에서만 쓰세요)
#   --no-systemd                                 정기 수집(타이머)을 등록하지 않습니다(기억하지 않으니 실행할 때마다 적으세요)
#
# 모든 확인과 토큰 교환이 끝난 뒤에 파일을 바꿉니다. 그 전에 실패하면 이미 설치된 에이전트와 설정은 그대로입니다.
# 종료 코드: 0 성공 · 1 설치·수집 실패 · 2 인자·설정 오류 · 3 서버에 닿지 못해 등록·전송 실패 · 4 서버가 거절(이미 등록된 서버 등) · 6 서버가 토큰을 거부
set -eu
LC_ALL=C; export LC_ALL        # 문자 범위와 명령의 출력이 로캘에 따라 달라지지 않게 한다
umask 022
PATH=$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin   # su 로 얻은 셸에는 sbin 이, RHEL 의 sudo 에는 /usr/local/bin 이 없다

RUN_DIR=/run
INSTALL_DIR=/usr/local/lib/swinventory
CONF_DIR=/etc/swinventory
STATE_DIR=/var/lib/swinventory
HELPER_DIR=/var/lib/swinventory-helper
UNIT_DIR=/etc/systemd/system
DMI_SERIAL=/sys/class/dmi/id/product_serial
DOCKER_SOCKET=/var/run/docker.sock
AGENT=$INSTALL_DIR/swinventory-agent.pyz
CONFIG=$CONF_DIR/agent.json

SERVER_URL=""; ALLOW_HTTP=0; CA_FILE=""; CLIENT_CERT=""; CLIENT_KEY=""
TOKEN=""; TOKEN_FILE=""; TOKEN_STDIN=0; NO_ENROLL=0
PYZ=""; AGENT_URL=""; SHA256=""; DOWNLOAD_ONLY=0; OUT=""
USER_NAME=""; PYTHON=""; INTERVAL=""; NO_SYSTEMD=0; CONTAINERS=auto; SERIAL_FILE=""
UNINSTALL=0; PURGE=0
STAGE=""; PLACED=""; EXPLAINED=0; KEPT=" 이미 설치된 에이전트와 설정은 바꾸지 않았습니다."

info() { echo "==> $1"; }
quit() { EXPLAINED=1; exit "$1"; }
die()  { echo "ERROR: $1" >&2; quit "${2:-1}"; }

# 준비한 파일(토큰 포함)을 치운다. 설명 없이 멈춘 명령의 종료 코드는 위 표의 뜻과 겹칠 수 있어 1 로 바꾼다.
finish() {
  status=$?
  for target in $PLACED; do rm -f "$target.new"; done
  [ -z "$STAGE" ] || rm -rf "$STAGE"
  if [ "$status" -ne 0 ] && [ "$EXPLAINED" -eq 0 ]; then
    echo "ERROR: 마치지 못했습니다.$KEPT 위의 오류를 해결한 뒤 다시 실행하세요." >&2
    status=1
  fi
  exit "$status"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM PIPE      # dash 는 신호로 끝나면 EXIT 트랩을 실행하지 않는다

while [ $# -gt 0 ]; do
  option=$1; shift
  case "$option" in
    --token-stdin) TOKEN_STDIN=1; continue ;;
    --no-enroll) NO_ENROLL=1; continue ;;
    --allow-insecure-http) ALLOW_HTTP=1; continue ;;
    --containers) CONTAINERS=on; continue ;;
    --no-containers) CONTAINERS=off; continue ;;
    --no-systemd) NO_SYSTEMD=1; continue ;;
    --download-only) DOWNLOAD_ONLY=1; continue ;;
    --uninstall) UNINSTALL=1; continue ;;
    --purge) PURGE=1; continue ;;
    -h|--help) sed -n '2,/^[^#]/s/^# \{0,1\}//p' "$0"; exit 0 ;;
  esac
  value=${1-}
  case "$option" in
    --server-url) SERVER_URL=$value ;;
    --token) TOKEN=$value ;;
    --token-file) TOKEN_FILE=$value ;;
    --ca-file) CA_FILE=$value ;;
    --client-cert) CLIENT_CERT=$value ;;
    --client-key) CLIENT_KEY=$value ;;
    --pyz) PYZ=$value ;;
    --agent-url) AGENT_URL=$value ;;
    --sha256) SHA256=$value ;;
    --out) OUT=$value ;;
    --user) USER_NAME=$value ;;
    --python) PYTHON=$value ;;
    --interval) INTERVAL=$value ;;
    --dmi-serial-file) SERIAL_FILE=$value ;;
    *) die "알 수 없는 옵션입니다: $option" 2 ;;
  esac
  [ -n "$value" ] || die "$option 에 값이 필요합니다." 2
  shift
done

has_systemd() { [ "$NO_SYSTEMD" -eq 0 ] && [ -d "$RUN_DIR/systemd/system" ] && command -v systemctl >/dev/null 2>&1; }
unit_value() { systemctl show -p "$2" "$1" | sed 's/^[^=]*=//'; } # 유닛 속성

# --- 에이전트 파일 ------------------------------------------------------------

find_python() {
  if [ -z "$PYTHON" ]; then       # 지난번에 --python 으로 고른 것
    PYTHON=$(sed -n "s|^ExecStart=\([^ ]*\) $AGENT .*|\1|p" "$UNIT_DIR/swinventory.service" 2>/dev/null) || PYTHON=""
    [ -x "$PYTHON" ] || PYTHON=python3
  fi
  found=$(command -v "$PYTHON") || die "Python 을 찾을 수 없습니다: $PYTHON. Python 3.9 이상을 설치하거나 --python 으로 지정하세요."
  case "$found" in /*) PYTHON=$found ;; *) PYTHON=$PWD/$found ;; esac      # 유닛에는 절대 경로만 쓸 수 있다
}

check_source() {
  [ -z "$SHA256" ] || printf '%s\n' "$SHA256" | grep -Eqx '[0-9a-fA-F]{64}' || die "--sha256 은 16진수 64자여야 합니다." 2
  SHA256=$(printf '%s' "$SHA256" | tr 'A-F' 'a-f')
  [ -n "$AGENT_URL" ] || return 0
  [ -z "$PYZ" ] || die "--pyz 와 --agent-url 은 함께 쓸 수 없습니다." 2
  [ -n "$SHA256" ] || die "--agent-url 에는 --sha256 이 필요합니다. 내려받은 파일을 이 해시로 확인합니다." 2
  case "$AGENT_URL" in
    https://*) return 0 ;;
    http://*) [ "$ALLOW_HTTP" -eq 0 ] || return 0 ;;
  esac
  die "--agent-url 은 https:// 주소여야 합니다(실험실에서만 --allow-insecure-http 로 http:// 를 씁니다)." 2
}

# 에이전트를 준비 폴더로 가져와 해시를 확인한다. 확인한 사본만 설치하므로 그사이 원본이 바뀌어도 상관없다.
save_agent() { # 사설 CA
  if [ -n "$AGENT_URL" ]; then
    "$PYTHON" -I - "$AGENT_URL" "$1" "$STAGE/agent.pyz" <<'PY' || die "에이전트를 내려받지 못했습니다: $AGENT_URL. 주소와 네트워크를, 사설 CA 를 쓰면 --ca-file 도 확인하세요."
import ssl, sys, urllib.request
url, ca, target = sys.argv[1:]
# Redirect 를 따라가면 HTTPS 원본이 다른 호스트나 HTTP 로 넘길 수 있다. 고정 SHA-256 확인 전에 리다이렉트하지 않는다.
urllib.request.HTTPRedirectHandler.redirect_request = lambda *_: None
try:
    with urllib.request.urlopen(url, context=ssl.create_default_context(cafile=ca or None), timeout=60) as response, open(target, "wb") as out:
        out.write(response.read())
except Exception as exc:
    sys.exit(str(exc))
PY
  else
    cat "$PYZ" > "$STAGE/agent.pyz" || die "--pyz 파일을 읽을 수 없습니다: $PYZ" 2
  fi
  [ -n "$SHA256" ] || return 0
  actual=$("$PYTHON" -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$STAGE/agent.pyz")
  [ "$actual" = "$SHA256" ] ||
    die "에이전트의 SHA-256 이 다릅니다(지정한 값 $SHA256, 실제 값 $actual). 서버의 파일이 바뀌었으면 화면에서 명령을 다시 만드세요."
}

if [ "$DOWNLOAD_ONLY" -eq 1 ]; then
  [ -n "$AGENT_URL" ] || die "--download-only 에는 --agent-url 이 필요합니다." 2
  find_python; check_source
  STAGE=$(mktemp -d)
  save_agent "$CA_FILE"
  [ -n "$OUT" ] || OUT=$(mktemp)
  mv -f "$STAGE/agent.pyz" "$OUT"
  echo "$OUT"
  exit 0
fi

# --- 계정 --------------------------------------------------------------------

[ "$(id -u)" -eq 0 ] || die "root 로 실행하세요(sudo). 설치에만 root 가 필요하고 수집은 비특권 계정이 합니다." 2
[ "$PURGE" -eq 0 ] || [ "$UNINSTALL" -eq 1 ] || die "--purge 는 --uninstall 과 함께 씁니다." 2

is_agent_account() {
  account=$(getent passwd "$USER_NAME") || return 1
  case "$account" in
    "$USER_NAME":*:"$STATE_DIR":*/nologin|"$USER_NAME":*:"$STATE_DIR":*/false) ;;
    *) return 1 ;;
  esac
  gid=$(id -g "$USER_NAME") || return 1
  [ "$gid" != 0 ] && [ "$(id -gn "$USER_NAME")" = "$USER_NAME" ] && [ "$(id -G "$USER_NAME")" = "$gid" ] || return 1
  group=$(getent group "$USER_NAME") || return 1
  case "${group##*:}" in ''|"$USER_NAME") return 0 ;; *) return 1 ;; esac
}
require_agent_account() {
  is_agent_account || die "'$USER_NAME' 은 전용 서비스 계정이 아닙니다. 홈이 $STATE_DIR 이고, 로그인 셸과 추가 그룹이 없고, 같은 이름의 전용 그룹을 쓰는 계정이어야 합니다." 2
}

if [ -z "$USER_NAME" ]; then      # 지난번에 --user 로 고른 계정
  USER_NAME=$(stat -c %U "$STATE_DIR" 2>/dev/null) || USER_NAME=""
  is_agent_account || USER_NAME=swinventory
fi
case "$USER_NAME" in [!a-z_]*|*[!a-z0-9_-]*) die "--user 에는 소문자·숫자·_·- 로 된 계정 이름을 적으세요: $USER_NAME" 2 ;; esac
case "$USER_NAME:$(id -u "$USER_NAME" 2>/dev/null || :)" in root:*|*:0) die "수집에는 비특권 계정이 필요합니다. --user 에 root 는 쓸 수 없습니다." 2 ;; esac

# --- 제거 --------------------------------------------------------------------

remove_helper() {
  if [ -d "$RUN_DIR/systemd/system" ] && [ -e "$UNIT_DIR/swinventory-containers.timer" ]; then
    systemctl disable --now swinventory-containers.timer >/dev/null 2>&1 || :
    systemctl stop swinventory-containers.service >/dev/null 2>&1 || :
  fi
  rm -f "$UNIT_DIR/swinventory-containers.service" "$UNIT_DIR/swinventory-containers.timer" "$INSTALL_DIR/containers-helper.sh"
  rm -rf "$HELPER_DIR"            # 에이전트는 이 폴더가 있으면 컨테이너를 수집하는 서버로 본다
}

if [ "$UNINSTALL" -eq 1 ]; then
  KEPT=""
  if [ -d "$RUN_DIR/systemd/system" ]; then
    systemctl disable --now swinventory.timer >/dev/null 2>&1 || :
    systemctl stop swinventory.service >/dev/null 2>&1 || :
  fi
  remove_helper
  rm -f "$UNIT_DIR/swinventory.service" "$UNIT_DIR/swinventory.timer"
  if [ -d "$RUN_DIR/systemd/system" ]; then
    systemctl daemon-reload
    systemctl reset-failed swinventory.service swinventory-containers.service >/dev/null 2>&1 || :
  fi
  rm -rf "$INSTALL_DIR"
  if [ "$PURGE" -eq 0 ]; then
    info "제거했습니다. 설정·토큰·보관 중인 스냅샷은 $CONF_DIR 와 $STATE_DIR 에 남겼습니다(--purge 로 지웁니다)."
    exit 0
  fi
  if is_agent_account; then userdel "$USER_NAME"; fi
  rm -rf "$CONF_DIR" "$STATE_DIR"
  info "제거했습니다. 설정·토큰·보관 중인 스냅샷·계정도 지웠습니다. 다시 설치하려면 관리자가 이 서버의 수집 토큰을 먼저 회수해야 합니다."
  exit 0
fi

# --- 확인과 준비(설치된 것은 아직 바꾸지 않는다) -----------------------------------

command -v runuser >/dev/null 2>&1 || die "runuser 명령이 없습니다. util-linux 패키지를 설치한 뒤 다시 실행하세요."
find_python
"$PYTHON" -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' ||
  die "$PYTHON 은 Python $("$PYTHON" -I -c 'import sys; print("%d.%d" % sys.version_info[:2])') 입니다. 3.9 이상을 설치하고 --python 으로 지정하세요."

[ -n "$AGENT_URL$PYZ" ] || PYZ=$(dirname "$0")/swinventory-agent.pyz      # root 가 읽을 코드라 스크립트 옆에서만 찾는다
[ -n "$AGENT_URL" ] || [ -f "$PYZ" ] || die "에이전트 파일이 없습니다: $PYZ. --pyz 나 --agent-url 로 지정하세요." 2
check_source

STAGE=$(mktemp -d "$RUN_DIR/swinventory.XXXXXX")      # 토큰이 디스크에 남지 않게 /run 에 둔다
prepare() { # 옵션 원본 준비한-파일
  if [ -n "$2" ]; then cat "$2" > "$STAGE/$3" || die "$1 파일을 읽을 수 없습니다: $2" 2
  elif [ -f "$CONF_DIR/$3" ]; then cat "$CONF_DIR/$3" > "$STAGE/$3"      # 새로 고른 수집 계정은 아직 설정 폴더를 읽지 못한다
  fi
}
prepare --ca-file "$CA_FILE" ca.pem
prepare --client-cert "$CLIENT_CERT" client.pem
prepare --client-key "$CLIENT_KEY" client.key

# 있던 설정에서 지정한 것만 바꿔 준비 폴더에 쓴다. 설정 폴더에 둘 인증서와 토큰의 경로는 $1 폴더의 것으로 적는다.
write_config() { # 폴더 토큰을-새로-쓰면-1
  FOLDER=$1 NEW_TOKEN=$2 CONFIG=$CONFIG STAGE=$STAGE SPOOL=$STATE_DIR/spool.db SERVER_URL=$SERVER_URL ALLOW_HTTP=$ALLOW_HTTP \
  CA_FILE=$CA_FILE CLIENT_CERT=$CLIENT_CERT CLIENT_KEY=$CLIENT_KEY "$PYTHON" -I - <<'PY' || quit 2
import json, os, sys

env = os.environ
try:
    with open(env["CONFIG"], encoding="utf-8-sig") as source:
        config = json.load(source)
except FileNotFoundError:
    config = {}
except (OSError, ValueError):
    config = None
if not isinstance(config, dict):
    sys.exit(f"ERROR: 설정 파일을 JSON 으로 읽을 수 없습니다: {env['CONFIG']}. 고치거나 지운 뒤 다시 실행하세요. 아무것도 바꾸지 않았습니다.")

if env["SERVER_URL"]:
    config["server_url"] = env["SERVER_URL"]
    for name in ("json_dir", "allow_insecure_http"):      # 파일 출력과 함께 쓸 수 없고, 평문 허용은 그 주소에만 한 것이다
        config.pop(name, None)
if env["ALLOW_HTTP"] == "1":
    config["allow_insecure_http"] = True
for given, key, name in (("CA_FILE", "ca_file", "ca.pem"), ("CLIENT_CERT", "client_cert", "client.pem"), ("CLIENT_KEY", "client_key", "client.key")):
    if env[given] or config.get(key) == f"{os.path.dirname(env['CONFIG'])}/{name}":
        config[key] = f"{env['FOLDER']}/{name}"
if env["NEW_TOKEN"] == "1" or not (config.get("token") or config.get("token_file")):
    config["token_file"] = f"{env['FOLDER']}/token"
    config.pop("token", None)
config.setdefault("spool_path", env["SPOOL"])

url = str(config.get("server_url") or "")
if not url:
    sys.exit("ERROR: 서버 주소가 필요합니다. --server-url https://inventory.example.com 처럼 지정하세요.")
if not url.startswith("https://") and not (url.startswith("http://") and config.get("allow_insecure_http")):
    sys.exit("ERROR: 서버 주소는 https:// 로 시작해야 합니다(실험실에서만 --allow-insecure-http 로 http:// 를 씁니다).")
if bool(config.get("client_cert")) != bool(config.get("client_key")):
    sys.exit("ERROR: --client-cert 와 --client-key 는 함께 지정하세요.")
with open(f"{env['STAGE']}/agent.json", "w", encoding="utf-8") as target:
    json.dump(config, target, indent=2, ensure_ascii=False)
    target.write("\n")
PY
}
setting() { # 설정-파일 이름
  [ ! -f "$1" ] || "$PYTHON" -I -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8-sig")).get(sys.argv[2]) or "")' "$1" "$2"
}
write_config "$STAGE" 1

clean() { tr -d '\r\357\273\277' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//'; }      # 다른 편집기가 넣은 BOM 과 CR 도 없앤다
STORED=$(setting "$CONFIG" token | clean)
stored_file=$(setting "$CONFIG" token_file)
stored_file=${stored_file:-$CONF_DIR/token}
if [ -z "$STORED" ] && [ -f "$stored_file" ]; then STORED=$(clean < "$stored_file"); fi
case "$STORED" in *[!!-~]*) STORED="" ;; esac      # 깨진 토큰은 없는 것과 같다
[ -n "$TOKEN" ] || TOKEN=${SWINV_TOKEN:-}
given=1
if [ "$TOKEN_STDIN" -eq 1 ]; then TOKEN=$(clean)
elif [ -n "$TOKEN_FILE" ]; then TOKEN=$(clean < "$TOKEN_FILE") || die "--token-file 을 읽을 수 없습니다: $TOKEN_FILE" 2
elif [ -n "$TOKEN" ]; then TOKEN=$(printf '%s' "$TOKEN" | clean)
else given=0; TOKEN=$STORED
fi
case "$TOKEN" in
  '') [ "$given" -eq 0 ] || die "받은 토큰이 비어 있습니다. 토큰 한 줄을 넣으세요." 2
      die "토큰이 필요합니다. 서버 등록 화면에서 받은 토큰을 파일에 넣고 --token-file 로 지정하세요." 2 ;;
  *[!!-~]*) die "토큰은 공백 없는 ASCII 한 줄이어야 합니다. 파일에 여러 줄이 있으면 새 토큰 한 줄만 남기세요." 2 ;;
esac
[ -z "$STORED" ] || printf '%s\n' "$STORED" > "$STAGE/token"

if has_systemd; then
  if [ -z "$INTERVAL" ]; then INTERVAL=$(sed -n 's/^OnCalendar=//p' "$UNIT_DIR/swinventory.timer" 2>/dev/null) || INTERVAL=""; fi      # 여러 줄일 수 있다
  INTERVAL=${INTERVAL:-hourly}
  if systemd-analyze calendar hourly >/dev/null 2>&1; then      # calendar 를 모르는 옛 systemd 에서는 등록한 뒤에 확인한다
    next=$(printf '%s\n' "$INTERVAL" | while IFS= read -r line; do systemd-analyze calendar -- "$line" 2>/dev/null || echo never; done)
    case "$next" in *never*)
      die "이 주기로는 수집이 돌지 않습니다: $INTERVAL. --interval 에 systemd 의 OnCalendar 표기로 적으세요. 예: hourly(매시), '*:0/30'(30분마다), '*-*-* 02:00:00'(매일 2시)" 2 ;;
    esac
  fi
fi

[ -z "$AGENT_URL" ] || info "에이전트를 내려받습니다: $AGENT_URL"
save_agent "$(setting "$STAGE/agent.json" ca_file)"

# product_serial 은 root 만 읽을 수 있어 설치할 때 옮겨 둔다. 자리표시자("To Be Filled By O.E.M." 등)는 에이전트와 같은 규칙으로 거른다.
"$PYTHON" -I - "$STAGE/agent.pyz" "${SERIAL_FILE:-$DMI_SERIAL}" > "$STAGE/dmi_serial" <<'PY' || die "swinventory 에이전트가 아니거나 손상된 파일입니다: ${PYZ:-$AGENT_URL}" 2
import sys
sys.path.insert(0, sys.argv[1])
try:
    from swinventory.common.hardware import clean_serial
except ImportError:
    sys.exit(1)
try:
    with open(sys.argv[2], encoding="utf-8", errors="replace") as source:
        serial = clean_serial(source.readline())
except OSError:
    serial = ""
if serial:
    print(serial)
PY
[ -s "$STAGE/dmi_serial" ] || [ -z "$SERIAL_FILE" ] || die "--dmi-serial-file 에서 시리얼을 읽지 못했습니다: $SERIAL_FILE" 2

want_containers() {
  case "$CONTAINERS" in on) return 0 ;; off) return 1 ;; esac
  [ ! -e "$CONF_DIR/no-containers" ] || return 1
  [ ! -e "$INSTALL_DIR/containers-helper.sh" ] || return 0      # 켜 둔 서버. 런타임이 잠시 멈춰 있어도 끄지 않는다
  command -v crictl >/dev/null 2>&1 || { command -v docker >/dev/null 2>&1 && [ -S "$DOCKER_SOCKET" ]; }
}
USE_HELPER=0; if want_containers; then USE_HELPER=1; fi      # 설치하는 사이에 런타임이 떠도 판단이 달라지지 않게 한 번만 정한다
# 런타임 소켓은 root 만 쓸 수 있어, 정해진 조회만 하는 헬퍼를 root 로 돌린다. 헬퍼는 해시를 확인한 에이전트 안에 들어 있다.
if [ "$USE_HELPER" -eq 1 ]; then
  "$PYTHON" -I -c 'import sys, zipfile; sys.stdout.buffer.write(zipfile.ZipFile(sys.argv[1]).read("swinventory/agent/containers-helper.sh"))' \
    "$STAGE/agent.pyz" > "$STAGE/containers-helper.sh"
fi

command -v ip >/dev/null 2>&1 ||
  echo "WARN: ip 명령이 없어 IP·MAC 을 수집하지 못합니다. iproute2(RHEL 계열은 iproute) 패키지를 설치하세요." >&2

# --- 등록 --------------------------------------------------------------------

if ! id -u "$USER_NAME" >/dev/null 2>&1; then
  info "수집 계정을 만듭니다: $USER_NAME (로그인할 수 없는 시스템 계정)"
  nologin=/usr/sbin/nologin; [ -x "$nologin" ] || nologin=/sbin/nologin      # busybox 의 command -v 는 경로 없이 이름만 답한다
  useradd --system --user-group --no-create-home --home-dir "$STATE_DIR" --shell "$nologin" "$USER_NAME"
fi
require_agent_account

# 정기 수집에는 없는 이 셸의 설정이 끼어들거나, 수집 계정이 읽지 못하는 폴더에서 돌지 않게 한다
for name in $(env | sed -n 's/^\(SWINV_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$name"; done
cd /
as_agent() { runuser -u "$USER_NAME" -- "$PYTHON" "$@"; }

issued=$TOKEN
if [ "$NO_ENROLL" -eq 0 ]; then
  info "서버에 등록합니다: $(setting "$STAGE/agent.json" server_url)"
  chgrp "$USER_NAME" "$STAGE"; chmod 0750 "$STAGE"
  status=0
  issued=$(printf '%s\n' "$TOKEN" | as_agent "$STAGE/agent.pyz" enroll --token-stdin --config "$STAGE/agent.json") || status=$?
  case "$status" in
    0) ;;
    2|3|4|6) die "이 서버를 등록하지 못했습니다.$KEPT 위의 이유를 해결한 뒤 다시 실행하세요." "$status" ;;
    *) die "이 서버를 등록하지 못했습니다(종료 코드 $status).$KEPT 위의 이유를 해결한 뒤 다시 실행하세요." ;;
  esac
fi
new_token=0
if [ "$issued" != "$STORED" ]; then new_token=1; printf '%s\n' "$issued" > "$STAGE/token"; fi
write_config "$CONF_DIR" "$new_token"

# --- 유닛 --------------------------------------------------------------------

cat > "$STAGE/swinventory.service" <<UNIT
[Unit]
Description=swinventory agent (설치 소프트웨어·커널 수집)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=$USER_NAME
Group=$USER_NAME
ExecStart=$PYTHON $AGENT collect --require-delivery --config $CONFIG
# 5 는 서버에 닿지 못해 스냅샷을 보관했다는 뜻이다. 다음 수집 때 함께 보낸다
SuccessExitStatus=5
TimeoutStartSec=300
# 누군가 스캔 폴더에 꽉 찬 잠금 파일을 잔뜩 두어도 서버의 메모리를 다 쓰지 않는다. 넘으면 프로젝트 의존성 수집만 실패한다
LimitDATA=1G
Nice=10
NoNewPrivileges=true
CapabilityBoundingSet=
UMask=0077
PrivateTmp=true
PrivateDevices=true
# 홈 폴더의 프로젝트도 수집한다
ProtectHome=read-only
ProtectSystem=strict
ReadWritePaths=$STATE_DIR
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
UNIT
cat > "$STAGE/swinventory.timer" <<UNIT
[Unit]
Description=swinventory agent 주기 실행

[Timer]
$(printf '%s\n' "$INTERVAL" | sed 's/^/OnCalendar=/')
RandomizedDelaySec=10min
Persistent=true

[Install]
WantedBy=timers.target
UNIT
cat > "$STAGE/swinventory-containers.service" <<UNIT
[Unit]
Description=swinventory 컨테이너 헬퍼 (root·읽기 전용 조회)

[Service]
Type=oneshot
ExecStart=/bin/sh $INSTALL_DIR/containers-helper.sh $HELPER_DIR
# 멈춘 런타임은 명령마다 30초씩 기다린 뒤 실패를 기록한다. 그보다 먼저 끊으면 지난 결과가 정상으로 보인다
TimeoutStartSec=300
Nice=10
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=$HELPER_DIR
RestrictAddressFamilies=AF_UNIX
ProtectKernelModules=true
ProtectControlGroups=true
UNIT
cat > "$STAGE/swinventory-containers.timer" <<UNIT
[Unit]
Description=swinventory 컨테이너 헬퍼 주기 실행

[Timer]
OnBootSec=2min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
UNIT

# --- 교체 --------------------------------------------------------------------

# 대상 옆에 모두 써 둔 뒤 이름만 바꾼다. 디스크가 가득 차도 쓰던 파일은 그대로다.
place() { # 권한 그룹 준비한-파일 대상
  PLACED="$PLACED $4"
  install -m "$1" -o root -g "$2" "$STAGE/$3" "$4.new"
}
install -d -m 0755 -o root -g root "$INSTALL_DIR"
mkdir -p "$CONF_DIR"
[ -d "$STATE_DIR" ] || install -d -m 0750 -o "$USER_NAME" -g "$USER_NAME" "$STATE_DIR"
place 0755 root agent.pyz "$AGENT"
[ -z "$CA_FILE" ] || place 0644 "$USER_NAME" ca.pem "$CONF_DIR/ca.pem"
[ -z "$CLIENT_CERT" ] || place 0640 "$USER_NAME" client.pem "$CONF_DIR/client.pem"
[ -z "$CLIENT_KEY" ] || place 0640 "$USER_NAME" client.key "$CONF_DIR/client.key"
[ "$new_token" -eq 0 ] || place 0640 "$USER_NAME" token "$CONF_DIR/token"
[ ! -s "$STAGE/dmi_serial" ] || place 0640 "$USER_NAME" dmi_serial "$CONF_DIR/dmi_serial"
place 0640 "$USER_NAME" agent.json "$CONFIG"
if has_systemd; then for unit in swinventory.service swinventory.timer; do place 0644 root "$unit" "$UNIT_DIR/$unit"; done; fi
if [ "$USE_HELPER" -eq 1 ]; then
  place 0755 root containers-helper.sh "$INSTALL_DIR/containers-helper.sh"
  if has_systemd; then for unit in swinventory-containers.service swinventory-containers.timer; do place 0644 root "$unit" "$UNIT_DIR/$unit"; done; fi
fi

KEPT=""
if has_systemd; then systemctl stop swinventory.service >/dev/null 2>&1 || :; fi      # 도는 에이전트는 제 파일을 다시 열어 모듈을 읽는다
trap '' HUP INT TERM      # 새 에이전트와 옛 설정이 섞인 채로 멈추지 않는다
for target in $PLACED; do mv -f "$target.new" "$target"; done
trap 'exit 1' HUP INT TERM
chgrp "$USER_NAME" "$CONF_DIR"; chmod 0750 "$CONF_DIR"
if [ "$(stat -c %U "$STATE_DIR")" != "$USER_NAME" ]; then      # 수집 계정을 바꿨다
  chown -hR "$USER_NAME:$USER_NAME" "$STATE_DIR"
  chgrp -hR "$USER_NAME" "$CONF_DIR"
fi
info "에이전트를 설치했습니다: $AGENT"
if [ "$new_token" -eq 1 ] && [ "$NO_ENROLL" -eq 0 ]; then
  info "이 서버에만 쓸 수 있는 토큰을 받아 저장했습니다. 등록 토큰은 저장하지 않았으니, 파일로 전달했다면 그 파일을 지우세요."
fi

# --- 정기 수집 -----------------------------------------------------------------

case "$CONTAINERS" in on) rm -f "$CONF_DIR/no-containers" ;; off) : > "$CONF_DIR/no-containers" ;; esac
if [ "$USE_HELPER" -eq 1 ]; then
  install -d -m 2750 -o root -g "$USER_NAME" "$HELPER_DIR"       # setgid: 헬퍼가 만드는 파일을 에이전트의 그룹이 읽는다
else
  remove_helper
fi
if has_systemd; then
  systemctl daemon-reload      # 켜져 있던 타이머도 새 주기로 다시 예약한다
  systemctl enable -q --now swinventory.timer
fi
if [ "$USE_HELPER" -eq 1 ]; then
  info "컨테이너 헬퍼를 실행합니다(root, 조회만 합니다)."
  if has_systemd; then
    systemctl enable -q --now swinventory-containers.timer
    systemctl start swinventory-containers.service ||
      echo "WARN: 조회하지 못한 컨테이너 런타임이 있습니다. 15분마다 다시 시도합니다. 이유: journalctl -u swinventory-containers.service" >&2
  else
    /bin/sh "$INSTALL_DIR/containers-helper.sh" "$HELPER_DIR" ||
      echo "WARN: 조회하지 못한 컨테이너 런타임이 있습니다. 이유는 위에 있습니다." >&2
  fi
fi

info "지금 한 번 수집합니다."
status=0
if has_systemd; then      # 정기 수집과 같은 유닛으로 실행해, 그 제한 안에서도 되는지까지 본다
  where="기록: journalctl -u swinventory.service"
  systemctl start swinventory.service || status=1
  if [ "$(unit_value swinventory.service ExecMainCode)" = 1 ]; then      # 신호로 끝났으면 종료 코드가 아니라 신호 번호가 온다
    code=$(unit_value swinventory.service ExecMainStatus)
    [ "$code" -eq 0 ] || status=$code
  fi
  journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$(unit_value swinventory.service InvocationID)" 2>/dev/null || :
  next=$(unit_value swinventory.timer NextElapseUSecRealtime)
  [ -n "$next" ] || die "설치는 끝났지만 정기 수집이 예약되지 않았습니다. 이유: systemctl status swinventory.timer"
  info "정기 수집: $INTERVAL (다음 실행 $next)"
else
  where="이유는 위에 있습니다."
  as_agent "$AGENT" collect --require-delivery --config "$CONFIG" || status=$?
  [ "$NO_SYSTEMD" -eq 1 ] ||
    echo "NOTE: systemd 가 없어 정기 수집을 등록하지 않았습니다. cron 등으로 주기마다 $USER_NAME 계정에서 실행하세요: $PYTHON $AGENT collect --config $CONFIG" >&2
  [ "$USE_HELPER" -eq 0 ] ||
    echo "NOTE: 컨테이너를 계속 수집하려면 이 조회도 root 로 15분마다 실행하세요: /bin/sh $INSTALL_DIR/containers-helper.sh $HELPER_DIR" >&2
fi
case "$status" in
  0) info "스냅샷을 서버에 전달했습니다." ;;
  2) die "설치는 끝났지만 수집 계정이 설정을 읽지 못했습니다. $where" 2 ;;
  4) die "설치는 끝났지만 서버가 스냅샷을 거절했습니다. $where" 4 ;;
  5) die "설치는 끝났지만 서버에 전달하지 못해 스냅샷을 보관했습니다. 연결되면 다음 수집 때 함께 보냅니다. 서버 주소·방화벽·인증서를 확인하세요. $where" 3 ;;
  6) die "설치는 끝났지만 서버가 이 서버의 토큰을 거부했습니다. 관리자가 토큰을 회수했으면 새 등록 토큰으로 다시 실행하세요. $where" 6 ;;
  *) die "설치는 끝났지만 수집이 실패했습니다(종료 코드 $status). $where" ;;
esac
