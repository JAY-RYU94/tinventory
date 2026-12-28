# shellcheck shell=bash
# 종단 검증 스크립트(e2e_docker·e2e_ansible·e2e_k8s)가 source 하는 준비·검사·정리.
#
# 설치 명령은 HTTPS 주소만 받으므로 운영과 같게 둔다: 사설 CA → nginx(deploy/nginx 의 예시 설정) → 서버 → PostgreSQL.
# 이름이 실행마다 달라 다른 프로젝트와 섞이지 않는다. 끝나면 이 실행이 만든 컨테이너·네트워크·볼륨·이미지·임시 파일을 지운다.
# 실패한 검사가 하나라도 있으면 종료 코드는 1 이고, 도중에 멈추거나 신호로 끊겨도 0 으로 끝나지 않는다.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

PY=${PY:-.venv/bin/python}
RUN=swinv-e2e-$(openssl rand -hex 4)
NET=${RUN}_default
URL=https://inventory.example.com   # nginx 예시 설정의 server_name
AGENT=/usr/local/lib/swinventory/swinventory-agent.pyz
TMP=$(mktemp -d)
OUT=$TMP/out                        # 마지막 검사가 실행한 명령의 출력
PORT=0 passed=0 failed=0
completed=0                         # 스크립트의 마지막 줄이 1 로 바꾼다. 신호로 끊기면 마지막 명령의 종료 코드로는 알 수 없다
exec 3>&1 4>&2                      # 검사 도중에 끊겨도 마지막 안내는 화면에 보이게 한다
ENROLL_TOKEN=$(openssl rand -hex 16)
READ_TOKEN=$(openssl rand -hex 16)
ADMIN_TOKEN=$(openssl rand -hex 16)

export WITH_WINDOWS=${E2E_WINDOWS:-0}   # 1 이면 서버 이미지에 Windows 에이전트도 빌드해 넣는다(느리다)
export POSTGRES_PASSWORD=$RUN SWINV_INGEST_TOKENS=$ENROLL_TOKEN SWINV_READ_TOKENS=$READ_TOKEN SWINV_ADMIN_TOKENS=$ADMIN_TOKEN
export SWINV_PUBLIC_URL=$URL SWINV_TRUSTED_PROXIES=127.0.0.1 SWINV_FEED_SYNC_HOURS=0   # 검증이 새벽 3시에 걸쳐도 밖으로 묻지 않는다

# --- 검사 ---
pass() { passed=$((passed + 1)); echo "PASS $1"; }
bad() { failed=$((failed + 1)); echo "FAIL $1"; }
show() { sed 's/^/    /' "$1"; }

# exits 종료코드 설명 명령…   출력은 $OUT 에 남고, 기대와 다르면 보여 준다
exits() {
  local want=$1 what=$2 code=0
  shift 2
  "$@" >"$OUT" 2>&1 || code=$?
  if [ "$code" = "$want" ]; then pass "$what"; else bad "$what (종료 코드 $code, 기대 $want)"; show "$OUT"; fi
}
check() { exits 0 "$@"; }                             # 설명 명령…
says() {                                              # 설명 문구 [파일]   바로 앞 명령의 출력에 문구가 있다
  if grep -qF -- "$2" "${3:-$OUT}"; then pass "$1"; else bad "$1 (출력에 없음: $2)"; show "${3:-$OUT}"; fi
}
same() {                                              # 설명 기대 실제
  if [ "$2" = "$3" ]; then pass "$1"; else bad "$1"; echo "    기대: $2"; echo "    실제: $3"; fi
}

# 준비 단계의 명령. 평소에는 조용하고, 실패하면 출력을 보여 준 뒤 멈춘다
quiet() {
  local code=0
  "$@" >"$TMP/quiet" 2>&1 || code=$?
  [ "$code" -eq 0 ] || { echo "실패한 명령(종료 코드 $code): $*"; show "$TMP/quiet"; } >&2
  return "$code"
}

# 성공할 때까지 되풀이하고, 끝내 안 되면 마지막 출력을 보여 준다. 바쁜 컴퓨터에서는 서버나 파드 하나가 뜨는 데 몇 분 걸리므로 넉넉히 준다
within() {   # 초 명령…
  local deadline=$((SECONDS + $1)) output
  shift
  until output=$("$@" 2>&1); do
    [ "$SECONDS" -lt "$deadline" ] || { echo "$output"; return 1; }
    sleep 1
  done
}

# --- 서버 ---
cat >"$TMP/compose.yml" <<YAML
services:
  server:
    image: $RUN-server
    ports: !override ["127.0.0.1::443"]
    networks: {default: {aliases: ["${URL#https://}"]}}
  proxy:
    image: nginx:1.28-alpine
    network_mode: service:server
    depends_on: {server: {condition: service_healthy}}
    volumes:
      - ./deploy/nginx/swinventory.conf:/etc/nginx/conf.d/default.conf:ro
      - "$TMP/tls:/etc/nginx/tls:ro"
YAML

compose() { docker compose --env-file /dev/null -p "$RUN" -f docker-compose.yml -f "$TMP/compose.yml" "$@"; }   # 개발자의 .env 는 쓰지 않는다

# 서버를 올리고 응답할 때까지 기다린다. nginx 는 서버의 네트워크 안에서 돌아서, 서버를 다시 띄우면 nginx 도 새로 만들어야 한다
up() {
  quiet compose up -d --wait "$@"
  quiet compose up -d --wait --force-recreate proxy
  PORT=$(compose port server 443)
  PORT=${PORT##*:}
  quiet within 300 api /healthz -f
}

api() { curl -sS --noproxy '*' --cacert "$TMP/ca.pem" --connect-to "${URL#https://}:443:127.0.0.1:$PORT" "${@:2}" "$URL$1"; }   # 경로 [curl 인자…]
status() { api "$1" -o /dev/null -w '%{http_code}' "${@:2}"; }
get() { api "$1" -f -H "Authorization: Bearer $READ_TOKEN"; }
admin() { api "$1" -f -H "Authorization: Bearer $ADMIN_TOKEN" "${@:2}"; }
send() { admin "$2" -X "$1" -H 'Content-Type: application/json' -d "$3"; }   # 메서드 경로 JSON
field() { "$PY" -c "import json, sys; sys.tracebacklimit = 0; d = json.load(sys.stdin); print($1)"; }   # 파이썬 식(응답은 d)
host_id() { get /v1/hosts | field "next(h['host_id'] for h in d if h['hostname'] == '$1')"; }
detail() { get "/v1/hosts/$(host_id "$1")"; }
sha256() { openssl dgst -sha256 -r | cut -d' ' -f1; }

# --- 대상 서버(컨테이너) ---
host() {   # 이름 docker create 인자…(이미지와 명령까지). machine-id 는 systemd 가 부팅하며 만들기 전에 넣는다
  local name=$1
  shift
  quiet docker create --name "$RUN-$name" --hostname "$name" --network "$NET" "$@"
  openssl rand -hex 16 >"$TMP/machine-id"
  chmod 644 "$TMP/machine-id"
  quiet docker cp "$TMP/machine-id" "$RUN-$name:/etc/machine-id"
  quiet docker start "$RUN-$name"
}
systemd_host() {   # 이름 더할 패키지 [docker create 인자…]   systemd 가 부팅을 마칠 때까지 기다린다
  local name=$1 packages=$2
  shift 2
  quiet docker build -t "$RUN-systemd:1" - <<DOCKERFILE
FROM ubuntu:22.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-sysv dbus python3 iproute2 $packages
CMD ["/sbin/init"]
DOCKERFILE
  host "$name" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -e container=docker "$@" "$RUN-systemd:1"
  # shellcheck disable=SC2016  # $ 는 컨테이너의 셸이 푼다
  quiet within 300 on "$name" sh -c 'case "$(systemctl is-system-running)" in running|degraded) ;; *) systemctl list-jobs; exit 1 ;; esac'
}
on() { docker exec "$RUN-$1" "${@:2}"; }   # 이름 명령…
put() { docker exec -i "$RUN-$1" sh -c 'umask 077; mkdir -p "$(dirname "$1")"; cat >"$1"' sh "$2"; }   # 이름 경로 < 내용
agent() { on "$1" runuser -u swinventory -- python3 "$AGENT" "${@:2}" --config /etc/swinventory/agent.json; }   # 이름 에이전트 인자…
collect() {   # 이름   컨테이너 헬퍼와 에이전트를 한 번 돌린다. systemd 가 있으면 설치된 유닛으로 돌린다
  if on "$1" test -d /run/systemd/system; then
    on "$1" systemctl start swinventory-containers.service && on "$1" systemctl start swinventory.service
  else
    on "$1" sh /usr/local/lib/swinventory/containers-helper.sh /var/lib/swinventory-helper && agent "$1" collect --require-delivery
  fi
}
sudo_account() {   # 이름 계정   비밀번호 없이 sudo 를 쓰는 관리자 계정
  quiet on "$1" useradd --create-home --shell /bin/bash "$2"
  put "$1" "/etc/sudoers.d/$2" <<<"$2 ALL=(ALL) NOPASSWD: ALL"
}
give_enrollment_files() {   # 이름   화면의 설치 명령에 적힌 자리(/path/to/…)에 등록 토큰(root 만 읽는다)과 CA 를 둔다
  put "$1" /path/to/ingest-token <<<"$ENROLL_TOKEN"
  quiet on "$1" chmod 755 /path /path/to
  quiet docker cp "$TMP/ca.pem" "$RUN-$1:/path/to/ca.pem"
}
no_enrollment_leftovers() {   # 이름   등록 토큰도 설치에 쓴 임시 폴더도 없다. 토큰이 프로세스 인자에 보이지 않게 표준 입력으로 넘긴다
  # shellcheck disable=SC2016  # $ 는 컨테이너의 셸이 푼다
  docker exec -i "$RUN-$1" sh -c '
    [ -z "$(ls -d /run/swinventory* /tmp/swinv-* 2>/dev/null)" ] || exit 1
    grep -rFf - /etc/swinventory /usr/local/lib/swinventory /var/lib/swinventory
    [ $? -eq 1 ]' <<<"$ENROLL_TOKEN"
}

# --- 끝내기 ---
finish() {
  local name
  exec >&3 2>&4
  trap - EXIT ERR
  set +e
  [ "$completed" -eq 1 ] || echo "중단: 검사를 끝까지 하지 못했습니다."
  if [ "$completed" -eq 0 ] || [ "$failed" -gt 0 ]; then
    echo "--- 서버 로그 끝부분"
    compose logs --no-color --tail 40 server proxy
  fi
  docker ps -a --filter "name=$RUN-" --format '{{.Names}}' | while read -r name; do quiet docker rm -fv "$name"; done
  quiet compose down -v
  docker images --filter "reference=$RUN-*" --format '{{.Repository}}:{{.Tag}}' | while read -r name; do quiet docker image rm "$name"; done
  rm -rf "$TMP"
  echo
  echo "통과 $passed · 실패 $failed"
  [ "$completed" -eq 1 ] && [ "$failed" -eq 0 ] || exit 1
}
trap finish EXIT
trap '[ "$BASH_SUBSHELL" -gt 0 ] || echo "중단한 곳: ${BASH_SOURCE[0]##*/} $LINENO행" >&2' ERR

# --- 사설 CA 와 서버 인증서 ---
mkdir "$TMP/tls"
cat >"$TMP/openssl.cnf" <<CNF
[req]
prompt = no
distinguished_name = name
x509_extensions = ca
[name]
CN = swinventory e2e
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign
subjectKeyIdentifier = hash
[server]
subjectAltName = DNS:${URL#https://}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
CNF
quiet openssl req -x509 -newkey rsa:2048 -nodes -days 2 -config "$TMP/openssl.cnf" -keyout "$TMP/ca.key" -out "$TMP/ca.pem"
quiet openssl req -new -newkey rsa:2048 -nodes -config "$TMP/openssl.cnf" -keyout "$TMP/tls/privkey.pem" -out "$TMP/server.csr"
quiet openssl x509 -req -days 2 -in "$TMP/server.csr" -CA "$TMP/ca.pem" -CAkey "$TMP/ca.key" -CAcreateserial \
  -extfile "$TMP/openssl.cnf" -extensions server -out "$TMP/tls/fullchain.pem"
