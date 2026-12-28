#!/bin/bash
# C# Windows 에이전트 종단 검증(Linux 컨테이너에서 가능한 범위):
#   1) C# 클라이언트(HttpClient)가 실제 Python 서버에 등록 토큰으로 등록하고, 받은 토큰으로 스냅샷 2건을 올린다 → 서버 diff 가 기대한 이벤트만 만든다
#   2) 같은 코드의 Linux 트리밍 바이너리로 `doctor` 를 실제 실행: 이 서버용 토큰·등록 토큰·잘못된 토큰(401)·조회 토큰(403)·서버 없음
# Windows 에서만 되는 것(설치·레지스트리·PowerShell·서비스 계정 권한)은 scripts/e2e_windows_install.ps1 이 Windows 에서 확인한다.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-.venv/bin/python}
RUNTIME=mcr.microsoft.com/dotnet/runtime-deps:10.0@sha256:77715ec065db6f182bcccc57fe46b35d526b81d31c0bb0ff951ade2d2adcd414
ENROLL=e2e-enroll-token-01 READ=e2e-read-token-0001
WORK=$(mktemp -d "${TMPDIR:-/tmp}/swinv-winagent.XXXXXX")
PORT=$("$PY" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
API=http://127.0.0.1:$PORT FROM_CONTAINER=http://host.docker.internal:$PORT

fail=0
pass() { echo "PASS $*"; }
bad() { echo "FAIL $*"; fail=1; }
get() { curl -fsS -H "Authorization: Bearer $READ" "$API$1"; }
value() { "$PY" -c "import json, sys; d = json.load(sys.stdin); print($1)"; }
cleanup() {
  [ -z "${SERVER:-}" ] || kill "$SERVER" 2>/dev/null || true
  if [ $fail -eq 0 ]; then rm -f "$WORK"/* && rmdir "$WORK" || true; else echo "서버와 빌드의 기록: $WORK"; fi
}
trap cleanup EXIT

SWINV_DB_URL=sqlite:///$WORK/inventory.db SWINV_INGEST_TOKENS=$ENROLL SWINV_READ_TOKENS=$READ SWINV_SECRET_FILE=$WORK/secret.key \
  "$PY" -m swinventory.server serve --host 0.0.0.0 --port "$PORT" --log-level warning >"$WORK/server.log" 2>&1 &
SERVER=$!
for _ in $(seq 1 40); do curl -fsS "$API/healthz" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "$API/healthz" >/dev/null && pass "서버 기동" || { bad "서버 기동"; cat "$WORK/server.log"; exit 1; }

# 1) C# 클라이언트 → 실제 서버
if SWINV_E2E_SERVER=$FROM_CONTAINER SWINV_E2E_TOKEN=$ENROLL windows-agent/build.sh interop >"$WORK/interop.log" 2>&1; then
  pass "C# 에이전트가 등록 토큰을 이 서버용으로 바꾸고, 그 토큰으로 스냅샷 2건을 올림(등록 토큰으로는 올리지 못함)"
else bad "C# 등록·업로드"; tail -20 "$WORK/interop.log"; fi
HOST=11111111-2222-3333-4444-555555555555
host=$(get "/v1/hosts/$HOST") || { bad "호스트가 등록되지 않음"; exit 1; }
got=$(value "'|'.join((d['host']['os_family'], d['host']['os_name'], d['kernel']['running']))" <<<"$host")
[ "$got" = "windows|Windows Server 2022 Standard|10.0.20348.2500" ] && pass "Windows 호스트로 보임(OS·커널은 두 번째 스냅샷의 값)" || bad "호스트 정보: $got"
got=$(get "/v1/events?host=$HOST" | value "sorted((e['event_type'], e['subject_key']) for e in d)")
want="[('ip_added', '10.1.2.4'), ('ip_removed', '10.1.2.3'), ('kernel_changed', 'running'), ('package_installed', 'KB5036000'), ('package_version_changed', 'Git'), ('port_opened', 'tcp/8443')]"
[ "$got" = "$want" ] && pass "변경 이벤트가 정확히 6건: 설치·버전 변경·포트 열림·IP 교체·커널 업데이트" || bad "이벤트: $got"
got=$(get "/v1/network/listening?notable=true" | value "sorted({(r['port'], r['service']) for r in d})")
[ "$got" = "[(135, 'msrpc'), (3389, 'rdp')]" ] && pass "모든 주소에 열린 MSRPC(135)·RDP(3389)만 주의 포트이고 루프백 전용 5432 는 빠짐" || bad "주의 포트: $got"

# 2) Linux 트리밍 바이너리
if windows-agent/build.sh publish-linux >"$WORK/publish.log" 2>&1; then pass "Linux 트리밍 단일 파일로 빌드"; else bad "Linux 빌드"; tail "$WORK/publish.log"; exit 1; fi
agent() { docker run --rm --add-host host.docker.internal:host-gateway -v "$PWD/windows-agent/artifacts/linux:/a:ro" -e SWINV_ALLOW_INSECURE_HTTP=true -e SWINV_TOKEN "$RUNTIME" /a/swinventory-agent "$@" 2>&1; }
doctor() { out=$(SWINV_TOKEN=$1 agent doctor --server-url "$2") && rc=0 || rc=$?; }   # out, rc

doctor "$(curl -fsS -H "Authorization: Bearer $ENROLL" -H 'Content-Type: application/json' -d '{"host_id":"e2e-doctor-host","hostname":"doctor01"}' "$API/v1/enroll" | value "d['token']")" "$FROM_CONTAINER"
sed 's/^/  | /' <<<"$out"
[ $rc -eq 0 ] && grep -q "^PASS 서버 연결·토큰 .*만료 없음" <<<"$out" && pass "doctor(이 서버용 토큰): 정상(0)" || bad "doctor(이 서버용 토큰) rc=$rc"
grep -q "^PASS JSON 직렬화" <<<"$out" && grep -q "^PASS 네트워크 API" <<<"$out" && pass "doctor: 트리밍한 빌드에서 JSON(source generator)·네트워크 API 가 동작" || bad "doctor JSON·네트워크"
grep -q "^SKIP 레지스트리 읽기" <<<"$out" && pass "doctor: Windows 가 아니면 레지스트리 점검은 SKIP" || bad "doctor SKIP"
refused() { # 이름 토큰 주소 기대하는 문구
  doctor "$2" "$3"
  [ $rc -eq 1 ] && grep -q "^FAIL 서버 연결·토큰 .*$4" <<<"$out" && ! grep -qF "$2" <<<"$out" && pass "doctor($1): 이유와 함께 실패(1), 토큰은 출력하지 않음" || { bad "doctor($1) rc=$rc"; sed 's/^/  | /' <<<"$out"; }
}
refused "등록 토큰" $ENROLL "$FROM_CONTAINER" "등록용 토큰"
refused "잘못된 토큰" e2e-wrong-token-001 "$FROM_CONTAINER" "HTTP 401"
refused "조회 토큰" $READ "$FROM_CONTAINER" "HTTP 403"
refused "없는 서버" $ENROLL http://host.docker.internal:1 "연결하지 못했"
out=$(agent print) && rc=0 || rc=$?
[ $rc -eq 3 ] && grep -q "Windows 전용" <<<"$out" && pass "Linux 에서 print 는 안내와 함께 3 으로 끝남" || bad "Linux 에서 print rc=$rc: $out"
agent --help >/dev/null && pass "--help" || bad "--help"

echo
[ $fail -eq 0 ] && echo "E2E 전체 통과" || echo "E2E 실패 항목 있음"
exit $fail
