#!/bin/bash
# 실제 환경 종단 검증: 서버+PostgreSQL ← 실제 Linux 컨테이너 3종에 설치한 에이전트
#   ubuntu  systemd 가 도는 서버. 서버가 만든 설치 명령을 글자 그대로 실행한다(curl 없음, root)
#   debian  같은 명령을 sudo 계정으로 실행한다(systemd 없음)
#   rocky   미리 내려받은 에이전트 파일(--pyz)로 설치한다(systemd 없음)
# 변조 거부 → 설치·기준선 → 실제 변경과 이벤트 → 서버 장애와 재전송 → 커널 하한선·AI 리포트 → 제거 순서로 본다.
# 사용: scripts/e2e_docker.sh   (docker 와 인터넷이 필요하다. 몇 분 걸리고, 끝나면 만든 것을 모두 지운다)
# shellcheck disable=SC2016  # 작은따옴표 안의 $ 는 대상 컨테이너의 셸이 푼다
# shellcheck source=scripts/e2e_lib.sh
. "$(dirname "$0")/e2e_lib.sh"

HOSTS="ubuntu debian rocky"
AI_KEY=sk-$(openssl rand -hex 16)
AI_HEADER=$(openssl rand -hex 16)
export SWINV_AI_ENDPOINT_ALLOWLIST=llm
SOCKET=/var/run/docker.sock

spooled() { on "$1" runuser -u swinventory -- python3 -c "import sqlite3; print(sqlite3.connect('/var/lib/swinventory/spool.db').execute('select count(*) from spool').fetchone()[0])"; }
events() { get "/v1/events?limit=1000&type=$1" | field "sorted(((e['hostname'], e['subject_key'], e['old_value'], e['new_value']) for e in d), key=str)"; }
listen() {   # 이름 포트 주소   받을 준비가 될 때까지 기다린다
  docker exec -d "$RUN-$1" sh -c "echo \$\$ >/run/port-$2; exec python3 -m http.server $2 --bind $3"
  quiet on "$1" python3 -c "
import socket, time
for _ in range(100):
    if socket.socket().connect_ex(('127.0.0.1', $2)) == 0: break
    time.sleep(0.1)
else: raise SystemExit('포트 $2 가 열리지 않는다')"
}

echo "서버 이미지를 만들고 서버를 띄웁니다. 처음에는 몇 분 걸립니다."
up --build

echo "--- 서버"
check "HTTPS 로 서버와 PostgreSQL 이 응답한다" api /healthz -f
same "API 문서는 기본으로 꺼져 있다" 404 "$(status /openapi.json)"
mcp() { api /mcp "${@:2}" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -H 'MCP-Protocol-Version: 2025-11-25' -d "$1"; }
reader=(-f -H "Authorization: Bearer $READ_TOKEN")
same "MCP 초기화" swinventory "$(mcp '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}' "${reader[@]}" | field "d['result']['serverInfo']['name']")"
same "MCP 조회" 0 "$(mcp '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"inventory_hosts","arguments":{}}}' "${reader[@]}" | field "d['result']['structuredContent']['total']")"
same "토큰 없는 MCP 요청은 거부한다" 401 "$(mcp '{}' -o /dev/null -w '%{http_code}')"

echo "--- 설치 명령과 배포 파일"
enrollment=$(get '/v1/enrollment?ca=true')
COMMAND=$(field "d['commands']['linux']" <<<"$enrollment")
AGENT_SHA=$(field "d['agents']['linux']['sha256']" <<<"$enrollment")
INSTALLER_SHA=$(field "d['agents']['linux']['installer_sha256']" <<<"$enrollment")
same "설치 명령에는 토큰이 없다" False "$(field "'$ENROLL_TOKEN' in json.dumps(d)" <<<"$enrollment")"
same "등록 토큰은 관리자가 요청하면 따로 준다" "$ENROLL_TOKEN" "$(admin '/v1/enrollment?include_token=true' | field "d['ingest_token']")"
same "조회 토큰으로는 등록 토큰을 볼 수 없다" 403 "$(status '/v1/enrollment?include_token=true' -H "Authorization: Bearer $READ_TOKEN")"
same "등록 토큰으로는 수집 결과를 보낼 수 없다" 403 "$(status /v1/ingest -H "Authorization: Bearer $ENROLL_TOKEN" -H 'Content-Type: application/json' -d '{}')"
api /download/SHA256SUMS -f >"$TMP/SHA256SUMS"
while read -r sha name; do
  case "$name" in install.*) continue ;; esac   # 설치 스크립트는 /install 로만 나간다
  same "$name: 토큰 없이 받을 수 있고 목록의 해시와 같다" "$sha" "$(api "/download/$name" -f | sha256)"
done <"$TMP/SHA256SUMS"
quiet api /download/swinventory-agent.pyz -f -o "$TMP/agent.pyz"
quiet api /install/linux.sh -f -o "$TMP/install.sh"

echo "--- 대상 서버 준비"
systemd_host ubuntu bc -v "$SOCKET:/run/docker.sock"
host debian --init -v "$SOCKET:$SOCKET" debian:12 sleep infinity
host rocky --init -v "$SOCKET:$SOCKET" rockylinux:9 sleep infinity
quiet on debian sh -c 'apt-get update && apt-get install -y python3 iproute2 sudo'
sudo_account debian ops
quiet on rocky dnf install -y python3 iproute shadow-utils util-linux
# 컨테이너 헬퍼가 읽을 진짜 런타임: 이 도커 데몬의 소켓과 정적 CLI
quiet docker create --name "$RUN-cli" docker:cli
quiet docker cp "$RUN-cli:/usr/local/bin/docker" "$TMP/docker"
for n in $HOSTS; do
  quiet docker cp "$TMP/docker" "$RUN-$n:/usr/local/bin/docker"
  quiet docker cp "$TMP/agent.pyz" "$RUN-$n:/root/agent.pyz"
  quiet docker cp "$TMP/install.sh" "$RUN-$n:/root/install.sh"
  put "$n" /root/serial <<<"E2E-SN-$n"
  give_enrollment_files "$n"
  listen "$n" 8080 0.0.0.0
done
listen ubuntu 7070 127.0.0.1
listen rocky 6379 0.0.0.0
quiet on ubuntu sh -c 'mkdir -p /home/alice/app && echo django==4.2.1 >/home/alice/app/requirements.txt && chmod 777 /home/alice/app'
check "[ubuntu] curl·wget 이 없는 서버다" on ubuntu sh -c '! command -v curl && ! command -v wget'

echo "--- 변조 거부"
ZEROS=$(printf '%064d' 0)
exits 1 "설치 스크립트가 명령의 해시와 다르면 실행하지 않는다" on debian sh -c "${COMMAND/$INSTALLER_SHA/$ZEROS}"
says "  이유를 알린다" "does not match the SHA-256 in this command. Nothing was run."
exits 1 "에이전트가 명령의 해시와 다르면 설치하지 않는다" on debian sh -c "${COMMAND/$AGENT_SHA/$ZEROS}"
says "  이유를 알린다" "에이전트의 SHA-256 이 다릅니다"
check "거절한 설치는 서버에 아무것도 남기지 않는다" on debian sh -c '! id swinventory && [ ! -e /usr/local/lib/swinventory ] && [ ! -e /etc/swinventory ]'
same "거절한 설치는 토큰도 받지 않는다" 0 "$(admin /v1/tokens | field "len(d)")"

echo "--- 설치"
check "[ubuntu] 서버가 만든 명령을 그대로 실행해 설치하고 첫 수집을 보낸다" on ubuntu sh -c "$COMMAND"
check "[debian] 같은 명령을 sudo 계정으로 실행한다" docker exec -u ops "$RUN-debian" sh -c "$COMMAND --dmi-serial-file /root/serial"
check "[rocky] 내려받은 파일로 설치한다" on rocky sh /root/install.sh --server-url "$URL" --token-file /path/to/ingest-token --ca-file /path/to/ca.pem \
  --pyz /root/agent.pyz --sha256 "$AGENT_SHA" --dmi-serial-file /root/serial
same "서버 3대가 등록된다" "debian rocky ubuntu" "$(get /v1/hosts | field "' '.join(sorted(h['hostname'] for h in d))")"
same "첫 수집은 기준선이라 이벤트가 없다" 0 "$(get /v1/events | field "len(d)")"
same "서버마다 자기에게만 쓰는 수집 토큰을 받는다" "$(get /v1/hosts | field "sorted(h['host_id'] for h in d)")" "$(admin /v1/tokens | field "sorted(t['host_id'] for t in d)")"
for n in $HOSTS; do
  same "[$n] 모든 수집기가 성공한다" "{}" "$(detail "$n" | field "d['host']['last_errors']")"
  check "[$n] 등록 토큰과 임시 폴더를 남기지 않는다" no_enrollment_leftovers "$n"
  check "[$n] 수집 계정은 시스템 계정이다" on "$n" sh -c '[ "$(id -u swinventory)" -lt 1000 ]'
  same "[$n] 토큰과 설정은 에이전트 계정만 읽을 수 있다" "640 root:swinventory 640 root:swinventory 600 swinventory:swinventory" \
    "$(on "$n" stat -c '%a %U:%G' /etc/swinventory/token /etc/swinventory/agent.json /var/lib/swinventory/spool.db | paste -sd ' ' -)"
done

echo "--- 재등록"
quiet on debian mv /etc/swinventory/token /root/token.lost
exits 4 "[debian] 쓰고 있는 토큰이 있는 서버는 다시 등록하지 않는다" on debian sh -c "$COMMAND"
says "  관리자가 할 일을 알린다" "이 서버의 수집 토큰을 회수한 뒤"
quiet on debian mv /root/token.lost /etc/swinventory/token
token_id=$(admin /v1/tokens | field "next(t['id'] for t in d if t['host_id'] == '$(host_id debian)')")
quiet admin "/v1/tokens/$token_id" -X DELETE
exits 6 "[debian] 회수한 토큰으로는 수집하지 못한다" agent debian collect
check "[debian] 회수한 뒤에는 같은 명령으로 다시 등록한다" on debian sh -c "$COMMAND --dmi-serial-file /root/serial"

echo "--- systemd 유닛(ubuntu)"
check "정기 수집의 다음 실행 시각이 잡혀 있다" on ubuntu sh -c 'systemctl is-active swinventory.timer && systemctl show -p NextElapseUSecRealtime --value swinventory.timer | grep .'
check "컨테이너 헬퍼의 타이머도 돈다" on ubuntu systemctl is-active swinventory-containers.timer
same "읽을 수 있는 홈 폴더의 프로젝트를 수집한다" "['4.2.1']" "$(detail ubuntu | field "[p['version'] for p in d['packages'] if (p['source'], p['name']) == ('pypi', 'django')]")"
put ubuntu /run/systemd/system/swinventory.service.d/probe.conf <<<$'[Service]\nExecStart=\nExecStart=/bin/sh -c \'cat /home/alice/app/requirements.txt && touch /home/alice/app/written\''
quiet on ubuntu systemctl daemon-reload
exits 1 "유닛 안에서는 누구나 쓸 수 있는 홈 폴더에도 쓰지 못한다" on ubuntu systemctl start swinventory.service
check "  이유는 읽기 전용이다" on ubuntu sh -c 'journalctl -u swinventory.service --no-pager | grep "Read-only file system" && [ ! -e /home/alice/app/written ]'
quiet on ubuntu mv /run/systemd/system/swinventory.service.d/probe.conf /root/
quiet on ubuntu systemctl daemon-reload
settings() { on ubuntu sha256sum /etc/swinventory/agent.json /etc/swinventory/token /etc/swinventory/ca.pem; }
before=$(settings)
exits 2 "수집이 돌지 않을 주기는 거절한다" on ubuntu sh /root/install.sh --pyz /root/agent.pyz --interval 1h
says "  쓸 수 있는 예를 보여 준다" "'*:0/30'"
# 매시 정각의 수집이 아래 검사에 끼어들지 않게 주기를 길게 바꾼다
check "주소와 토큰 없이 갱신하고 주기를 바꾼다" on ubuntu sh /root/install.sh --pyz /root/agent.pyz --sha256 "$AGENT_SHA" --interval yearly
check "  새 주기가 적용된다" on ubuntu grep -x 'OnCalendar=yearly' /etc/systemd/system/swinventory.timer
same "  서버 주소·토큰·CA 는 그대로다" "$before" "$(settings)"

echo "--- 네트워크·장비·컨테이너"
for n in $HOSTS; do
  same "[$n] 보고한 IP·MAC 이 도커가 아는 값과 같다" \
    "$(docker container inspect -f "{{with index .NetworkSettings.Networks \"$NET\"}}{{.IPAddress}} {{.MacAddress}}{{end}}" "$RUN-$n")" \
    "$(detail "$n" | field "next(i['addresses'][0].split('/')[0] + ' ' + i['mac'] for i in d['interfaces'] if i['name'] == 'eth0')")"
  same "[$n] 열어 둔 8080 을 수집한다" "['0.0.0.0']" "$(detail "$n" | field "[p['bind'] for p in d['ports'] if p['port'] == 8080]")"
  same "[$n] 물리 서버나 VM 이 아니라 컨테이너로 판정한다" container/docker "$(detail "$n" | field "d['hardware']['kind'] + '/' + d['hardware']['virt']")"
  same "[$n] 실제 도커에서 자기 컨테이너를 수집한다" "[('docker', 'running', '$(docker container inspect -f '{{.Config.Image}}' "$RUN-$n")')]" \
    "$(detail "$n" | field "[(c['runtime'], c['state'], c['image']) for c in d['containers'] if c['name'] == '$RUN-$n']")"
  same "[$n] 쿠버네티스 노드로 잘못 보지 않는다" None "$(detail "$n" | field "d['k8s']")"
  same "[$n] 헬퍼 결과는 root 만 쓰고 에이전트는 읽기만 한다" "2750 root:swinventory 640 root:swinventory 755 root:root" \
    "$(on "$n" stat -c '%a %U:%G' /var/lib/swinventory-helper /var/lib/swinventory-helper/docker_ps.jsonl /usr/local/lib/swinventory/containers-helper.sh | paste -sd ' ' -)"
  check "[$n] 에이전트 계정은 헬퍼 결과를 쓰거나 도커 소켓을 열 수 없다" on "$n" runuser -u swinventory -- \
    sh -c 'cd /var/lib/swinventory-helper && ! touch forged && ! docker ps'
done
for n in debian rocky; do   # 컨테이너에 보이는 시리얼은 이 컴퓨터의 것이거나 없다. 설치할 때 준 파일로 저장·보고 경로를 본다
  same "[$n] 설치 때 저장한 시리얼을 비특권 에이전트가 보고한다" "E2E-SN-$n 640 root:swinventory" \
    "$(detail "$n" | field "d['hardware']['serial']") $(on "$n" stat -c '%a %U:%G' /etc/swinventory/dmi_serial)"
done
same "[ubuntu] 루프백에만 연 포트를 구분한다" "['127.0.0.1']" "$(detail ubuntu | field "[p['bind'] for p in d['ports'] if p['port'] == 7070]")"
ubuntu_ip=$(docker container inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$RUN-ubuntu")
same "IP 로 서버를 찾는다" "['ubuntu']" "$(get "/v1/network/ips?q=$ubuntu_ip" | field "[r['hostname'] for r in d]")"
same "전체 주소에 연 redis(6379)를 주의 포트로 알린다" "[('rocky', 6379, 'redis')]" "$(get '/v1/network/listening?notable=true' | field "[(r['hostname'], r['port'], r['service']) for r in d]")"
same "개요에도 1대로 센다" 1 "$(get /v1/overview | field "d['notable_exposed_host_count']")"

echo "--- 자산 대장"
asset_id=$(send POST /v1/assets "{\"asset_no\":\"E2E-UBUNTU\",\"kind\":\"virtual\",\"host_id\":\"$(host_id ubuntu)\",\"primary_owner\":\"e2e-primary\",\"secondary_owner\":\"e2e-secondary\"}" | field "d['id']")
OWNERS="('e2e-primary', 'e2e-secondary')"
same "자산 상세가 정·부 담당자를 돌려준다" "$OWNERS" "$(get "/v1/assets/$asset_id" | field "(d['asset']['primary_owner'], d['asset']['secondary_owner'])")"
same "연결된 서버의 상세에도 나온다" "$OWNERS" "$(detail ubuntu | field "(d['asset']['primary_owner'], d['asset']['secondary_owner'])")"
same "CSV 에도 들어 있다" "[$OWNERS]" "$(get '/v1/assets?format=csv' | "$PY" -c "
import csv
rows = csv.DictReader(open(0, encoding='utf-8-sig'))
print([(r['primary_owner'], r['secondary_owner']) for r in rows if r['asset_no'] == 'E2E-UBUNTU'])")"

echo "--- 실제 변경과 이벤트"
quiet docker build -t "$RUN-extra:1" - <<<'FROM nginx:1.28-alpine'   # 이 실행만의 이름이라 다른 컨테이너의 변화와 섞이지 않는다
quiet docker run -d --name "$RUN-extra" "$RUN-extra:1" sleep infinity
quiet on ubuntu sh -c 'export DEBIAN_FRONTEND=noninteractive; apt-get install -y htop && apt-get remove -y bc && kill "$(cat /run/port-8080)"'
listen ubuntu 9091 0.0.0.0
quiet on debian apt-get install -y tree
quiet on rocky dnf install -y tree
for n in $HOSTS; do check "[$n] 다시 수집한다" collect "$n"; done
events package_installed >"$TMP/installed"
for expected in "('debian', 'tree'" "('rocky', 'tree'" "('ubuntu', 'htop'"; do says "설치한 패키지가 기록된다: $expected)" "$expected" "$TMP/installed"; done
same "지운 패키지만 기록된다" "[('ubuntu', 'bc')]" "$(get '/v1/events?limit=1000&type=package_removed' | field "sorted((e['hostname'], e['subject_key']) for e in d)")"
same "연 포트만 기록된다" "[('ubuntu', 'tcp/9091', None, '0.0.0.0')]" "$(events port_opened)"
same "닫은 포트만 기록된다" "[('ubuntu', 'tcp/8080', '0.0.0.0', None)]" "$(events port_closed)"
same "바뀌지 않은 IP·MAC·커널은 이벤트가 없다" "[] [] [] []" "$(for kind in ip_added ip_removed mac_changed kernel_changed; do events "$kind"; done | paste -sd ' ' -)"
same "새 컨테이너의 이미지가 서버마다 기록된다" "[('debian', '1'), ('rocky', '1'), ('ubuntu', '1')]" \
  "$(get '/v1/events?limit=1000&type=container_image_added' | field "sorted((e['hostname'], e['new_value']) for e in d if e['subject_key'] == '$RUN-extra')")"
same "이미지 목록에도 나온다" "['1']" "$(get /v1/images | field "[t['tag'] for i in d if i['repo'] == '$RUN-extra' for t in i['tags']]")"
same "소프트웨어 상세가 설치한 서버를 센다" 2 "$(get /v1/software/tree | field "len(d['hosts'])")"
same "다시 수집해도 담당자는 그대로다" "$OWNERS" "$(detail ubuntu | field "(d['asset']['primary_owner'], d['asset']['secondary_owner'])")"

echo "--- 서버 장애와 재전송"
quiet compose stop server
quiet on ubuntu apt-get install -y jq
check "[ubuntu] 서버가 내려가도 정기 수집은 실패로 남지 않는다" collect ubuntu
same "  전달하지 못했다는 것은 종료 코드로 남는다" 5 "$(on ubuntu systemctl show -p ExecMainStatus --value swinventory.service)"
same "  수집 결과 1건을 보관한다" 1 "$(spooled ubuntu)"
quiet on ubuntu apt-get remove -y jq
up server
check "[ubuntu] 서버가 돌아오면 다시 보낸다" collect ubuntu
same "  보관한 것이 남지 않는다" 0 "$(spooled ubuntu)"
same "  보관한 것부터 차례로 반영된다" "['package_installed', 'package_removed']" \
  "$(get "/v1/events?limit=1000&host=$(host_id ubuntu)" | field "[e['event_type'] for e in reversed(d) if e['subject_key'] == 'jq']")"

echo "--- 커널 하한선과 AI 리포트"
# 컨테이너는 이 컴퓨터의 커널을 쓴다. 이름이 붙은 커널(-azure, -linuxkit …)은 그 이름까지 적은 규칙이라야 판정한다
running=$(get /v1/kernels | field "d[0]['version']")
quiet send PUT /v1/settings/kernel-policy '{"rules":[{"os":"debian","min_kernel":"99.'"$running"'"}]}'
same "debian 계열 2대만 하한선에 못 미친다" 2 "$(get /v1/overview | field "d['noncompliant_count']")"
same "미달 목록도 같다" "['debian', 'ubuntu']" "$(get '/v1/kernels/hosts?compliant=false' | field "sorted(h['hostname'] for h in d)")"
quiet docker run -d --name "$RUN-llm" --network "$NET" --network-alias llm --user root -v "$PWD/scripts/fake_openai.py:/fake_openai.py:ro" "$RUN-server" \
  python -u /fake_openai.py --host 0.0.0.0 --expect-key "$AI_KEY" --expect-header "X-Gateway=$AI_HEADER"
ai='{"model":"fake-model","trust_zone":"internal","api_key":"'$AI_KEY'","extra_headers":[{"name":"X-Gateway","value":"'$AI_HEADER'"}],"auth_header":"X-Gateway"'
same "허용 목록에 없는 AI 주소는 저장하지 않는다" 422 \
  "$(status /v1/settings/ai -X PUT -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' -d "$ai,\"base_url\":\"http://db:8199/v1\"}")"
send PUT /v1/settings/ai "$ai,\"base_url\":\"http://llm:8199/v1\"}" >"$TMP/ai"
compose exec -T db psql -U swinv -d swinv -tAc "select value from app_settings where key = 'ai_config'" >>"$TMP/ai"
says "API 키와 추가 헤더는 암호문으로 저장한다" "enc:v1:" "$TMP/ai"
exits 1 "  설정 응답과 DB 에 평문이 없다" grep -F -e "$AI_KEY" -e "$AI_HEADER" "$TMP/ai"
compose logs --no-color >"$TMP/logs"
up --force-recreate server   # 컨테이너를 새로 만들어도 /data 볼륨의 키로 복호화해야 한다
same "서버 컨테이너를 새로 만든 뒤에도 저장한 키로 연결한다" True "$(send POST /v1/settings/ai/test '{}' | field "d['ok']")"
send POST /v1/reports '{}' | field "d['markdown']" >"$TMP/report"
says "서버가 센 결과로 리포트를 쓴다" "최소 커널 버전 미달" "$TMP/report"
says "  대상 수가 맞다" "- 규모: 2 호스트" "$TMP/report"
says "  대상 이름이 맞다" "- 대상: \`debian\`, \`ubuntu\`" "$TMP/report"
same "리포트가 저장된다" 1 "$(get /v1/reports | field "len(d)")"
same "근거 집계에 노출된 redis 가 들어 있다" "[6379]" "$(get /v1/reports/facts | field "[p['port'] for p in d['network']['notable_exposed_ports']]")"
docker logs "$RUN-llm" >"$TMP/llm" 2>&1
same "연결 시험과 리포트 요청이 저장한 인증값을 보낸다" 2 "$(grep -c 'key_ok=True custom_header_ok=True' "$TMP/llm")"
compose logs --no-color >>"$TMP/logs"
exits 1 "서버·nginx·DB 로그에 비밀값이 없다" grep -F -e "$AI_KEY" -e "$AI_HEADER" -e "$ENROLL_TOKEN" -e "$READ_TOKEN" -e "$ADMIN_TOKEN" "$TMP/logs"

echo "--- 제거"
check "[debian] 제거한다" on debian sh /root/install.sh --uninstall
check "  프로그램은 지우고 설정은 남긴다" on debian sh -c '[ ! -e /usr/local/lib/swinventory ] && [ -s /etc/swinventory/token ]'
check "[ubuntu] 설정까지 제거한다" on ubuntu sh /root/install.sh --uninstall --purge
check "  설정·상태·계정이 남지 않는다" on ubuntu sh -c \
  '[ ! -e /etc/swinventory ] && [ ! -e /var/lib/swinventory ] && [ ! -e /var/lib/swinventory-helper ] && ! id swinventory'
same "  유닛 파일도, 돌고 있거나 실패한 유닛도 남지 않는다" "" \
  "$(on ubuntu sh -c 'systemctl list-unit-files --no-legend "swinventory*"; systemctl list-units --all --no-legend "swinventory*"')"

completed=1
