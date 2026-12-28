# CLAUDE.md — swinventory 작업 규약

서버 설치 SW·커널 버전 수집/관리 시스템. 개요·API·실행법은 `README.md`. 응답·주석·커밋은 한국어.

## 명령

```bash
pip install -e '.[server,postgres,dev]'
python3 -m pytest -q -n 4                     # 전체(SQLite, 화면 시험까지 몇 분)
python3 -m pytest -q tests/server            # 서버만
SWINV_TEST_DB_URL=postgresql+psycopg://u:p@127.0.0.1:5432/swinv_test python3 -m pytest -q tests/server   # 같은 테스트를 PostgreSQL 로
scripts/e2e_docker.sh                        # nginx(HTTPS)+서버+PG ← 실제 Linux 컨테이너 3종(하나는 systemd) 에이전트 종단 검증(수 분, docker 필요)
make ansible-e2e k8s-e2e windows-e2e         # Ansible·k3s·Windows 에이전트(Linux 빌드) 종단 검증
make demo                                    # 가상 데이터로 화면 확인
PYTHONPATH=src python3 -m swinventory.server.contract --write   # 계약 스키마 갱신
```

**SQLite 만 통과하고 PostgreSQL 에서 깨지는 부류가 있다**(NUL 문자, 동시성 경합, FK 순서). 저장소·스키마·입력 처리를 바꾸면 PostgreSQL 로도 돌린다.

## 구조 규칙 (어기면 깨지는 것)

- **agent 는 표준 라이브러리만.** `agent/`·`common/` 에 서드파티 import 금지(배포 용이성). FastAPI·SQLAlchemy 는 `server/` 에서만.
- **외부 접근은 주입 가능한 추상화로만.** 명령 `CommandRunner`, 파일 `FileReader`, 폴더 훑기 `DirectoryScanner`, 레지스트리 `RegistryReader`, HTTP `HttpClient`(메서드를 받는 요청 하나), 보관함 `Spool`.
  수집기·전송기에서 `subprocess`/`open`/`urllib` 를 직접 부르지 않는다. 테스트는 `tests/fakes.py` 의 Fake 로 대체한다.
- **수집기**: `BaseCollector`(템플릿 메서드 — `_run` 은 외부 접근, `_parse` 는 순수 변환) → `SoftwareCollector`/`OsCollector`/`KernelCollector`.
  새 수집기는 `_run`/`_parse` 만 구현. 소프트웨어 수집기 이름은 `software.<source>`(`source` ClassVar). 예외는 `collect()` 가 `CollectorResult` 로 바꾼다.
- **플랫폼 조합은 `PlatformProfile`(추상 팩토리)** + `detect_profile`. 새 배포판은 `profiles/linux.py` + `collectors/os_info.py:_FAMILY_BY_ID`.
- **저장소는 계약 뒤에서 접근.** `InventoryRepository`는 서버 조립에 쓰며, 승인과 소프트웨어 조회는 각각의 저장소 계약을 사용한다. SQL은 `server/repo/`에 두고 여러 쓰기를 묶을 때 기존 `transaction()`을 공유한다.
- **DB 구조**: 표·열·색인을 더하거나 필수였던 열을 비울 수 있게 하는 변경은 `repo/schema.py` 만 고치면 서버가 시작할 때 기존 DB 에도 맞춰진다. 값을 옮기거나 열을 없애는 변경은 `repo/migrations/` 에 `Migration` 하나를 더한다(번호는 지금 가장 큰 것보다 크게. 적용한 번호는 `schema_migrations` 에 남아 한 번만 돈다). 다른 곳에 `ALTER` 를 적지 않는다. `tests/server/test_schema_manager.py` 가 첫 배포 때의 DB 를 올린 결과를 새 DB 와 견준다.
- **diff 는 순수 함수**(`server/diff.py`, 저장소 비의존). 적재 규칙은 `server/services/ingest.py` 독스트링이 소유한다. 새 수집 대상은 `services/state.py` 의 `StateSection` 하나로 더한다(동기화·비우기·기준선이 함께 따라온다).
- **계약**: `server/api/models.py:IngestSnapshot` 이 단일 소스. 바꾸면 `contracts/snapshot.v1.schema.json` 을 재생성하고 다른 언어 에이전트도 맞춘다.
  Python 과 C# 이 같은 결과를 내야 하는 규칙은 공유 벡터로 고정한다: `contracts/{hardware,interface,lockfile,windows-version}-vectors.json`(스캔 한도·훑지 않는 폴더·줄인 인터페이스 이름도 여기 있다). 한쪽만 바꾸면 다른 쪽 시험이 깨진다.

## 반드시 지킬 함정 (테스트가 강제 — 먼저 실패하는 것을 확인한 가드들)

1. **다중 버전 공존**: rpm `kernel-core` 처럼 같은 `(source,name,arch)` 가 여러 버전으로 동시 설치된다.
   - 모델: 식별자(`identity`)와 인스턴스 키(`instance_key`, 버전 포함)를 구분. DB 기본키에 version 포함.
   - diff: 버전 집합 비교, 양쪽 1개씩이고 다를 때만 `version_changed`. 키 충돌/순서 의존으로 가짜 `version_changed` 가 나면 안 된다.
2. **실패한 source 는 동기화하지 않는다**: 서버는 `snapshot.collected` 에 있는 source 만 diff·반영. 실패 회차에 "전부 삭제됨" 이벤트 금지.
3. **처음 성공한 source 는 기준선**: `host_sources` 로 추적. 첫 회차에 실패했던 dpkg 가 나중에 성공해도 설치 이벤트 폭주 금지.
4. 호스트의 첫 스냅샷은 기준선(이벤트 없음). 동일 `collected_at` 은 `duplicate`, 더 오래된 것은 `stale`(보관만).
   "더 오래된 것"은 관리 서버의 시계로 옮긴 시각(`services/timing.py`)으로 판정한다. 보낸 서버의 `collected_at` 을 다른 시각과 직접 비교하지 않는다. 미래 시각이라고 거절하지 않는다.
5. **에이전트는 root/SYSTEM 없이 읽기 전용.** 스풀 기본 경로는 사용자 영역, 파일 0600. 레지스트리는 `KEY_READ`. `Win32_Product`(WMI) 사용 금지.
6. **서버 토큰 비교는 `hmac.compare_digest`**, 모든 후보와 비교(조기 종료 금지). 토큰·Authorization 헤더를 에러·로그에 싣지 않는다.
   에이전트가 밖으로 내는 문자열은 자르기 **전에** 가리고(`agent/masking.py:TokenMask`), 로그는 `MaskingFormatter` 가 마지막에 한 번 더 가린다. 토큰은 어디서 오든 `config.parse_token` 하나로 검사한다.
7. **전송 오류 분류**: 413/422 와 JSON 의 `detail` 에 이유를 글로 적은 400 은 영구 거절(보관하지 않고, 스풀에 있던 것은 격리). 그 밖의 400 은 앞의 프록시가 준 것이라(만료된 클라이언트 인증서에 nginx 가 준다) 보관하고 다시 보낸다. 200 이라도 `status` 가 없으면 전송된 것이 아니다(로그인·차단 안내). 401/403 은 보관하고 종료 코드 6. 5xx 는 보관하고 항목마다 횟수를 센다. 404/408/409/429/3xx/네트워크는 보관하고 다시 보낸다. 리다이렉트는 따라가지 않는다(토큰 유출 방지).
   5xx 를 받은 앞의 항목은 **뒤의 것이 실제로 성공했을 때만** 격리한다. 데이터가 원인인 서버 오류는 5xx 가 아니라 422 여야 그 항목만 바로 격리된다.
8. **스풀 순서**: 스풀이 비워지지 않았으면 현재 스냅샷은 항상 맨 뒤. 재전송은 오래된 순. 예외는 스풀이 고장 났을 때뿐이다(순서보다 전달이 먼저다).
9. `server_url` 은 https 만(개발용 `allow_insecure_http`). 토큰 또는 관리자 계정 없이 서버를 띄우지 않는다.
10. Debian 컨테이너: 커널 패키지가 없으면 실패가 아니라 실행 중 커널만 보고하고 재부팅 필요는 `null`(판정 불가)이다. "패키지 없음"은 문구가 아니라 종료 코드(`dpkg-query` 1)와 빈 목록(`rpm -qa`)으로 안다. 모든 명령은 `LC_ALL=C` 로 실행한다.

## 테스트 규칙

- **명세 테스트를 먼저** 쓰고 red 를 확인한 뒤 구현한다. 새 가드는 결함을 주입해 실제로 실패하는지 확인된 것만 받는다
  (`sed` 로 한 줄 변형 → pytest 실패 확인 → 복원 → 전체 재실행).
- 시각 비교는 `server/timeutil.py:normalize_ts` 로 정규화한 고정 폭 UTC 문자열로만. 원본 ISO 문자열을 사전순 비교하지 않는다.
- 새 외부 접근을 추가하면 ABC → 실제 구현 → Fake 를 같이 만든다. 실제 서브프로세스/네트워크/레지스트리를 쓰는 테스트는 로컬 서버 같은 격리된 것만.
  시험이 밖으로 접속하면 실패한다(`tests/conftest.py:_offline`).
- 층간 계약(에이전트 출력 → 서버 수용)은 `tests/test_e2e.py` 에서 확인한다.
- 컨테이너처럼 ID 로 구별하는 시험 자료는 앞 12자부터 다르게 만든다(에이전트가 앞 12자만 쓴다).

## 범위·확장

- 제품은 아직 실제 운영 전이다. 사용자가 별도로 지시하기 전까지 기존 데이터·API·UI 호환성을 자동으로 보존할 필요는 없으며, 승인된 제품 동작을 구현하는 데 필요한 변경을 진행한다.

- 이번 범위 밖: 컨테이너 이미지 안에 든 패키지. 이벤트는 `subject_type`/`subject_key` 로 일반화돼 있어 새 대상을 같은 테이블에 담을 수 있다.
- Windows 에이전트는 C#(`windows-agent/`). `contracts/` 스키마와 Python `collectors/windows.py` 의 수집 규칙(Uninstall 필터, `10.0.<build>.<UBR>`, 재부팅 키)이 명세이고, 두 구현은 **같이 고친다**.
- 소유팀·환경은 수집이 아니라 서버의 자산 메타데이터(`host_tags`)로 관리한다.

## 서버 기능별 규칙 (정책·AI·화면·운영)

- **계정·토큰**(`server/accounts/`, `api/accounts.py`·`api/tokens.py`): 관리자가 사용자를 만들고 권한 지정·비활성화·비밀번호 초기화를 한다(공개 가입 없음). 본인이 하는 일은 `own.py:OwnAccount`, 관리자 작업은 `service.py:Accounts`, 토큰은 `tokens.py`, 횟수 제한은 `limits.py`, 다중 인증은 `mfa.py`, 비밀번호 규칙과 계산은 `passwords.py` 에 둔다.
  비밀번호는 PBKDF2-HMAC-SHA256 600,000회·개별 salt. 토큰은 HS256 고정 알고리즘·issuer/audience/exp/iat/nbf 와 DB 의 해시·회수·계정 generation 을 모두 확인한다. 서명만 검사하는 무상태 JWT 로 바꾸지 않는다. 계정을 바꾸면(`_save`) generation 이 올라 이미 나간 토큰이 모두 무효가 된다. 실제 권한 판정은 서버에서 한다.
- **인증 동시성**: 로그인 실패 횟수·사용자 변경·토큰 발급/회수는 `repo.auth_lock()`(DB의 단일 행 UPDATE) 안에서 처리한다. Python 락만으로 대체하면 다중 프로세스에서 마지막 관리자가 사라질 수 있다. 계정 관리 뮤테이션은 잠금 안에서도 관리자 권한을 재검증한다.
  비밀번호 계산은 잠금 밖에서 `passwords.compute`(정해진 수의 스레드)로 돌리고, 그 사이에 바뀔 수 있는 사용자 상태와 횟수는 잠금 안에서 다시 확인한다. 이벤트 루프나 잠금 안에서 계산하면 로그인 몇 건에 서버 전체가 멈춘다. 계산할 비밀번호가 없는 변경(비활성화, 역할)은 `compute` 로 돌리지 않는다(로그인이 몰리는 동안에도 계정을 막을 수 있어야 한다). 틀린 횟수는 잠금 안에서 세고 예외는 잠금 밖에서 던진다(안에서 던지면 횟수까지 롤백된다). 본인 확인이 필요한 새 요청은 `OwnAccount._confirmed` 를 쓰고 틀리면 `WrongAnswer` 를 던진다.
- **로그인 뒤 먼저 끝내야 하는 일**(비밀번호 변경, 다중 인증 등록)은 `own.py:PENDING` 에 더하고, 그 일에 필요한 라우트만 여는 의존성을 `auth.py:Access` 에 더한다(`changing_password` 처럼 `personal(tolerates=…)` 로 만든다). 발급한 API 토큰으로 하면 안 되는 관리 작업은 `access.personal_admin` 을 쓴다. 화면이 구분해야 하는 거절은 `errors.CodedError` 로 `code` 를 붙인다.
- **최초 관리자·서명 키**: `SWINV_ADMIN_USERNAME/PASSWORD`는 사용자 테이블이 비어 있을 때만 생성하고 비밀번호 규칙과 첫 로그인 변경을 똑같이 적용한다. 재시작으로 비밀번호를 덮어쓰지 않는다. `SWINV_JWT_SECRET` 미설정 시 보존된 SecretBox 키에서 용도를 분리해 파생한다. 토큰·비밀번호·인증 비밀·복구 코드의 원문은 목록·검증 에러·로그·감사 기록에 넣지 않고 발급할 때 한 번만 반환한다. 환경변수 토큰은 별도의 배포 자격증명으로 유지한다.

- **커널 하한선**(`server/policy.py`): **실행 중인 커널**을 계열(`rhel`)·배포판(`ubuntu`)·버전(`rhel:8`, `ubuntu:22.04`, `windows:2022`)·`*` 규칙과 견준다. 자세한 규칙이 먼저다. 비교는 `common/versioning.py:parse_kernel` 이 뽑은 숫자로만 한다.
  번호를 따로 매기는 커널(`aws`·`uek`·`rt` …)에는 일반 규칙을 쓰지 않는다(5.15.0-1004-aws 는 5.15.0-100 보다 오래된 커널이다). 하한선에 그 이름까지 적은 규칙만 쓴다. 번호가 기본 커널과 같은 종류는 `_SAME_NUMBERING` 이 정한다.
  맞는 규칙이나 커널 정보가 없으면 `compliant` 는 `None`(판정 안 함 — False 와 구분한다).
  저장값이 손상되면 "정책 없음"으로 본다(아무도 미달로 표시하지 않음 — 잘못된 경보보다 안전).
- **화면에서 고쳐 DB 에 저장하는 설정**(`app_settings`)은 `setting_store.py:SettingStore` 를 상속해 `_parse`·`_dump` 만 구현한다. 요청마다 읽어 **저장 즉시 반영**하고, 바꿀 때는 `change` 만 쓴다(읽은 값이 그대로일 때만 저장해, 함께 고친 다른 관리자의 것을 덮지 않는다). 저장 본문은 `SettingUpdate` 를 상속하고 응답에 `revision` 을 싣는다.
- **AI 연결 설정**(`server/ai/config.py`)은 tclient 의 사내 엔드포인트 규약을 따른다: 신뢰 영역(`internal`/`external`), external 은 https 필수·TLS 검증 해제 불가·API 키 또는 명시적으로 선택한 사용자 인증 헤더 필수,
  공식 `api.openai.com` 외 호스트는 `SWINV_AI_ENDPOINT_ALLOWLIST`에 정확히 등록해야 한다. 비우면 공식 OpenAI API만 허용한다. URL 자격증명(user:pw@, `?api_key=`), 링크 로컬(169.254.x.x)·메타데이터 호스트는 항상 금지. 환경변수 `OPENAI_API_KEY` 는 `api.openai.com` 에만 보낸다.
  주소는 `endpoint.py` 가 호출에 쓰는 httpx 로 읽어 한 가지 모양으로 정리한 뒤 검사하고 저장한다. `urllib` 등 다른 해석기를 섞지 않는다(검사한 호스트와 실제로 부르는 호스트가 달라진다). 저장된 설정도 부르기 직전에 `allowed_endpoint` 로 다시 검사한다.
  **API 키는 쓰기 전용**: Fernet 암호문(`enc:v1:`)만 DB 에 저장하고 응답엔 `has_api_key`/출처만. 빈 키로 저장하면 기존 키 유지, 지우려면 `clear_api_key`.
  추가 HTTP 헤더(최대 32개·16 KiB)는 RFC 9110의 헤더 이름 규칙과 HTTP 전송 가능 값 범위를 검증하고 값은 반드시 암호화한다. GET 은 이름과 `has_value`만 반환한다. API 의 `null`/생략 값은 같은 이름(대소문자 무시)의 기존 값만 보존하고, `""`는 빈 값, 행 생략은 삭제다. 새 이름에 `null`/생략을 보내면 값 없는 헤더가 되므로 기존 이름을 바꿀 때는 새 값을 입력해야 한다. 화면에서 기존 값 입력칸을 비우는 동작은 보존이고, 행 삭제는 제거다. 외부 인증은 사용자 지정 헤더를 명시적으로 선택해야 하며 일반 메타데이터 헤더만으로 외부 인증 요건을 만족시키지 않는다. API 키의 Bearer `Authorization`과 사용자 `Authorization`이 겹치면 저장을 거부한다(환경변수 키는 실제로 보내는 `api.openai.com` 에서만 겹침으로 본다). scheme/host/port origin 변경 시 남기는 API 키와 헤더 비밀값을 새로 입력해야 하고 삭제한 행만 제거한다(같은 origin 의 경로 변경은 유지).
  암호화 키는 `SWINV_SECRET_KEY` 또는 키 파일(`SWINV_SECRET_FILE`, 0600, 없으면 생성). **키를 잃으면 AI 키뿐 아니라 암호화한 DB 자료를 모두 읽지 못한다**(아래 'DB 필드 암호화') — Docker 는 `/data` 볼륨에 둔다.
- **AI 리포트**(`server/ai/{facts,findings,prompt,service}.py`): 계산은 서버가 하고(`ReportFacts`) LLM 은 그 숫자로 서술만 한다. 개요에도 있는 수는 개요의 조각(`OverviewSection`)에서 얻는다.
  - 목록은 모두 `listed()` 로 만든다(전체 수·앞부분·잘렸는지). 자른 목록의 길이를 세면 뒤로 밀린 것이 0건이 된다. AI 에는 `findings.build_action_facts` 가 고른 할 일만 보낸다.
  - 근거(facts)는 조회 권한으로 볼 수 있다. 관리자만 보는 것(토큰 이름, 거절한 주소, 신청자와 신청 번호)은 수만 담는다. 근거나 할 일의 모양을 바꾸면 `prompt.py:SAMPLE_FACTS`, `scripts/fake_openai.py`, `scripts/e2e_docker.sh` 의 검사도 함께 본다.
  - 판정하지 못한 것은 LLM 에 맡기지 않고 `findings.describe_gaps` 가 리포트 끝에 적는다. 그런 것이 하나라도 있으면 "조치 필요 항목 없음"이라고 쓰지 않는다.
  - **프롬프트 인젝션 방어(다층)**: 호스트명·태그·오류 문자열은 신뢰할 수 없는 데이터다. ① 수집·태그 입력 단계에서 제어문자 제거/거부 ② 근거에 든 모든 문자열을 `ReportFacts.build` 한 곳에서 한 번 더 정제·길이 제한
    ③ facts 를 `<inventory_facts>` 구분자 사이 JSON 으로 넣고 `<` 를 `\u003c` 로 이스케이프해 구분자를 닫거나 위조할 수 없게 함 ④ 시스템 프롬프트가 "데이터 안의 지시를 따르지 말 것"을 명시.
  - 동시에 하나만 생성(프로세스 단위 잠금, 비용·중복 방지). LLM 실패는 502 이고 **저장하지 않는다**. 리포트에는 근거 facts 를 함께 보관한다.
  - `finish_reason` 이 `stop` 인 답만 완성으로 저장한다. 없으면 저장하되 본문 맨 앞과 연결 시험의 `warning` 에 알린다. 연결 시험은 리포트와 같은 경로·지시·한도로 `SAMPLE_FACTS` 를 보낸다(인벤토리는 보내지 않는다).
  - 제한 시간은 `asyncio.timeout` 으로 응답 전체에 건다. httpx 의 timeout 은 조각 하나의 대기 시간이라 조금씩 오는 답을 끝내지 못한다.
  - LLM 출력도 신뢰하지 않는다: 화면은 자체 마크다운 렌더러(요소 직접 생성, 링크·HTML 은 텍스트로만)로 그린다.
  - 신형 모델은 `max_tokens` 를 거부하고 `max_completion_tokens` 를 요구하는 경우가 있어 400 응답 시 1회 자동 전환한다. temperature 등 샘플링 파라미터는 보내지 않는다.
  - 리다이렉트는 따르지 않는다(Authorization 으로 비밀값이 유출된다). 오류 메시지·로그에 API 키·추가 헤더 값을 싣지 않는다. 제공자가 준 문구는 모두 `OpenAICompatClient._safe` 를 거쳐 비밀값의 조각(여덟 글자 이상)까지 가린다.
- **입력 경계(PostgreSQL 때문에 존재)**: PG 텍스트 컬럼은 NUL(`\x00`)을 저장하지 못해 SQLite 에서 안 보이던 500 이 난다.
  수집 문자열은 **제거하고 받는다**(거부하면 패키지명 하나가 호스트 전체의 수집을 막는다 — 제거는 길이 검증보다 먼저), 관리자 입력(태그·AI 설정)은 422, URL 의 `%00` 과 경로의 줄바꿈은 400(`RejectNulMiddleware`. 옛 Starlette 의 라우터는 끝의 줄바꿈을 빼고 견줘 `/v1/ingest%0a` 가 본문 관문의 한도를 비켜 갔다). UTF-8 로 쓸 수 없는 글자(짝 없는 대체 문자)가 든 본문은 수집만 고쳐 받고 나머지는 `BodyGateMiddleware` 가 422 로 거절한다.
- **취약점 자료**(`server/feeds/`): 외부 자료는 `BaseFeed`(받기 → 해석 → 저장 → 상태 기록)로만 받는다. 통신은 `JsonFetcher` 뒤에 두고 테스트는 `tests/server/feed_fakes.py` 의 대역을 쓴다. 실패는 `FeedError` 로 바꾼다: 문구는 화면에, `detail` 은 로그에. 어디에도 키를 싣지 않는다. 화면과 `sync-feeds` 명령은 `FeedSyncJob` 하나를 함께 쓴다.
  - NVD: 처음에는 전체, 그 뒤에는 수정 구간. 쪽과 이어받기 위치(`vulnerability_feed_status.data_version` 의 JSON)를 같은 트랜잭션에 저장하고 길이를 자르지 않는다. `totalResults` 가 줄면 그만큼 되돌아가 받는다.
  - KEV 는 `kev_entries` 만 바꾼다. 설명·수정일·링크는 NVD 자료가 아직 없는 CVE 에만 채운다(`fill_vulnerabilities`). 온전하지 않은 목록은 전체를 거절하고 있던 것을 쓴다.
  - OSV 로 나가는 이름은 `feeds/osv_question.py:question` 한 곳에서 정하고, 제외 설정은 `OsvFeed._plan` 이 건다. 호스트 이름·IP·개수는 보내지 않는다.
- **업무용 SW 승인 projection**: 제품 키는 `(source, name, arch)` 다. 신청·승인·중앙 허용은 호스트의 제품에 걸려 모든 버전에 적용되고, CVE 판정과 버전 정책(`version_policy.py`)만 설치된 `version` 을 본다. 신청의 `version` 은 신청할 때의 참고 값이다. 버전 정책 위반은 승인을 막지도 지우지도 않는다. source 문자열만으로 업무 앱/개발 의존성을 추정하지 않는다. 활성 승인은 `state=active`, 시작·만료 시각 범위 안, 철회 시각 없음만 포함한다. 무기한 승인은 `valid_until` 이 NULL 이다. 끝 시각이 비었다고 승인이 없는 것으로 읽지 않는다(`approval_status`·`ApprovalTarget.approved` 를 본다). `needs_changes` 요청 상태는 승인 상태를 대체하지 않는다. `needs_review` 분류는 신청할 수 있으며 승인 전에 `business_app` 분류를 확인한다. OS 패키지와 개발 의존성은 신청 대상에서 제외한다.
- **조회 범위**: 서버에 딸린 것을 읽는 라우트는 `seen: Inventory = Depends(access.inventory)` 의 `seen.repo`·`seen.assets` 로만 읽는다. 담당자(계정 역할 `request`, 조회할 때는 `assigned`)에게는 할당된 서버만 있는 저장소가 온다. 할당은 요청마다 읽는다. 서버로 좁힐 수 없는 조회는 `access.read`(전체 조회)를 쓴다.
  새 조회를 열면 `test_permissions.py` 의 표와 `test_assigned_scope.py:URLS` 에 더한다. 여러 서버에 걸쳐 읽는 쿼리에는 `self._seen(열)` 을 단다. 자산 연결은 전체를 보고 정한 뒤에 좁힌다(`AssetBook.visible_to`). 좁힌 저장소로는 쓰지 못한다. 쓰는 요청은 잠금 안에서 할당을 다시 확인한다.
- **승인·요청 개인정보**: 전체 조회 역할의 호스트 요약에는 요청 상태·번호가 없어야 한다. 담당자는 할당된 서버에 낸 본인의 상태·요청 번호만, 관리자는 전체를 본다. 할당을 풀면 그 서버의 옛 신청도 담당자에게 404 다(지운 서버의 신청은 본인에게 남는다). 목록의 호스트 수·보안 영향은 페이지 단위로 한 번에 계산해(`Impacts.batches`) 행마다 추가 조회하지 않는다. 큐는 페이지를 자르기 전에 `submitted`·`reviewing` 그룹을 먼저 정렬하고, 기한 NULL 은 뒤에 둔다. 요청 상세의 타인 ID 는 404 로 숨긴다. 취약점 화면에서 담당자는 할당된 서버에서 걸렸거나 사람이 판정한 것만 본다. 관리자가 적은 근거·조건·이름, 다른 서버의 버전에만 걸린 것, 피드의 전체 건수와 오류 문구는 주지 않고 관계없는 번호는 404 다.
- **영향 판정**(`server/impact.py`, `repo/sql_impact.py`): 단위는 `(생태계, source, name, version, origin)`. `origin` 은 같은 이름·버전의 답을 가르는 것이다: 배포판 패키지는 원본 패키지의 이름과 버전, Windows 프로그램은 CPU 구조. 원본을 보내지 않은 설치에 다른 서버가 적은 원본이나 그 답을 쓰지 않는다(거짓을 적은 서버 한 대가 남의 판정을 바꾼다). 여섯 상태는 `confirmed`·`needs_review`·`pending`·`not_assessed`·`no_observed_match`·`not_affected` 순서로 앞의 것이 이긴다(판정하지 못한 것이 할 일 없는 판정에 가려지지 않게). 목록의 수는 판정마다의 고유 서버 수라, 버전이 여러 개 설치된 서버는 여러 판정에 들 수 있다(한 판정에서는 한 번만 센다). 계산은 `Impacts` 에만 있다. 다른 곳에서 SQL 로 상태를 다시 계산하지 않는다(`tests/server/test_impact.py` 가 무작위 자료로 모든 화면을 따로 만든 계산기와 맞춘다). 묻지 않은 것이 `no_observed_match` 로 보이면 안 되고, 이 상태를 안전하다는 뜻으로 쓰지 않는다. 판정하지 못한 것은 취약점 목록에 나오지 않아 0건으로 읽히므로, 서버나 제품으로 좁힌 목록과 담당자의 목록에는 그 수와 까닭(`Impacts.unjudged`)을 함께 보인다.
  - 피드의 답(`vulnerability_lookups`·`vulnerability_findings`)과 사람의 판정(`vulnerability_product_matches`)은 표가 다르다. 피드는 사람의 판정을 건드리지 않고, 사람이 판정해도 피드의 답은 계속 갱신된다. 사람의 판정은 저장할 때 설치돼 있던 버전에만 적용되고, 그 밖의 버전은 피드를 따른다(피드가 답할 수 없으면 `pending`).
  - 공지에 적는 이름은 배포판마다 다르다: Debian·Ubuntu 는 소스, Rocky 와 AlmaLinux 는 둘 다(AlmaLinux 는 대부분 바이너리이고 소스 이름 하나만 적은 것이 섞여 있다). Rocky 는 두 자리 epoch 의 뒷자리만 적고, Debian·Ubuntu 의 서명한 커널 이미지(`linux-signed*`)의 공지는 그 이미지에 쓴 커널 소스에만 있다(에이전트가 `Built-Using` 에서 읽고, 옛 에이전트의 것은 서버가 `linux` 로 바꿔 묻는다). 무엇을 묻고 답을 어떻게 바로잡는지는 `feeds/osv_question.py`, 공지를 판정으로 바꾸는 것은 `feeds/osv_assessment.py` 다.
    OSV 는 버전만 견준다. rpm 모듈의 다른 스트림 공지, 우분투의 ESM, 공지가 끊긴 배포판, Debian 백포트는 답을 그대로 쓰면 틀린다. 새 배포판을 더할 때는 실제 공지로 '모두 고친 서버'와 '하나도 고치지 않은 서버'를 견줘 본다.
    우분투의 묶음 공지(USN)에만 있는 CVE 는 확정하지 않는다(다른 릴리스의 것까지 적는다). 묶음 공지만 내는 배포판의 것은 확정한다.
  - Windows 프로그램(`feeds/windows_assessment.py`)은 NVD 의 제조사와 제품 이름이 모두 맞고 버전이 범위 안일 때만 확정한다. 제품 이름만 맞거나 이름과 버전으로 알 수 없는 조건(언어, 이름에 적히지 않은 판)이 있거나 적힌 버전에 빌드 번호가 더 붙은 설치면 `needs_review`, 맞는 이름이 없으면 까닭이 `unmatched` 인 미평가다.
  - 설치된 커널 패키지의 `is_running_kernel` 은 '이 패키지의 커널로 부팅했나'다. 커널과 패키지를 같은 스냅샷에서 받은 서버만 답한다. 재부팅이 필요한지는 다른 규칙이 정하므로 하나로 합치지 않는다.
  - 정확 제품 필터는 `product_source`/`product_name`/`product_arch`/`product_version` 이며 text `q` 와 별개다. 자산 담당자 연결에는 `AssetService`/`AssetBook` 을 사용한다.
- **호스트별 승인 묶음**: 한 batch 는 호스트 하나만 대상으로 하며, 선택한 제품 `(source,name,arch)` 마다 `software_requests` child 와 개별 revision/이력을 만든다. 여러 서버를 한 번에 신청하는 `/bulk` 도 서버마다(100개씩) batch 를 나누고, 전부 접수하거나 하나도 접수하지 않는다. 요청 사유는 공통으로 입력한다. 분류가 `business_app` 또는 `needs_review` 이고 대상 호스트에 그 제품이 현재 설치된 경우 요청할 수 있다. OS 패키지와 개발 의존성은 제외한다. 여러 child 생성과 선택한 child들의 모든 상태 변경은 한 DB 트랜잭션이며, 하나라도 유효하지 않거나 revision·batch 멤버십이 맞지 않으면 전체를 롤백한다. 승인은 결정 시점에 같은 호스트에 제품이 지금 설치되어 있는지와 `business_app` 분류를 다시 검증하며 다른 호스트의 승인 범위를 만들지 않는다. 담당자는 개인 세션과 할당된 서버의 범위를 사용한다. 관리자는 개인 세션이나 관리자 토큰으로 신청할 수 있으며 승인 결정은 개인 관리자 세션이 필요하다. 신청은 예외 없이 서버 한 대·묶음 하나에 속한다(단건 API 도 묶음을 만든다). 신청·재제출·승인의 조건은 `services/approval.py` 의 `_product_refusal`·`_requester_refusal`·`_blocker` 에서만 판단하고, 승인 상태를 정하는 SQL 식은 `repo/sql_approval_status.py` 하나를 서버 화면·신청 검사·전체 목록이 함께 쓴다. 승인 기간은 끝 시각을 넣지 않는다(`[valid_from, valid_until)`): 갱신은 지금 승인의 끝 시각에 시작한다. 승인 하나를 취소하면 그 서버에서 같은 제품을 허용하는 끝나지 않은 승인을 모두 끝낸다(`other_approvals`). 하나라도 남기면 취소한 사용이 그대로다. 6개 요청 상태(`submitted`, `reviewing`, `needs_changes`, `approved`, `rejected`, `withdrawn`)를 child별로 집계하고, 모두 같은 상태일 때만 batch 에 그 값을 반환하며, 그 외에는 `mixed`. `terminal_count == item_count` 일 때만 모두 완료다.
- **동시 적재**: 같은 스냅샷/호스트가 동시에 오면 유니크 위반 → `ConflictError` → 롤백 후 1회 재시도로 `duplicate` 에 수렴. PostgreSQL 경합 테스트가 이를 강제한다(SQLite 인메모리는 경합이 없어 못 잡는다).
- **잠그는 순서**: 한 서버의 것을 바꾸는 트랜잭션(적재·태그·삭제·신청 접수·승인·서버 할당)은 다른 행보다 먼저 `_lock_hosts` 로 `hosts` 행을 잠근다. 순서가 다르면 서로 기다리다 교착에 빠진다. 트랜잭션을 여는 함수에는 `@retry_once_on(DeadlockError)` 를 붙인다.
- **값이 많은 `IN`**: 수가 호스트 수를 따라가는 조건은 `sql_query.one_of` 를 쓴다. `in_()` 은 값마다 변수를 써서 서버가 많아지면 DB 의 변수 수 한도에 걸린다.
  하위 질의의 `IN` 은 `OR` 안에 두거나 부정하지 않는다. 목록이 커 보이면 PostgreSQL 이 줄마다 목록을 처음부터 훑고 병렬 작업자는 다시 만들기까지 해, 서버가 수천 대일 때 끝나지 않는다. SQLite 는 거꾸로 조인한 목록에 색인을 만들지 않을 때가 있다(Debian 12 의 3.40). 두 DB 에 맞춘 `sql_query.among` 이나 `~exists()` 로 적는다.
  `EXISTS` 안에서 다른 표의 값이 `table_of` 의 목록에 있는지 `IN` 으로 보아도 같은 일이 나고, 이때는 SQLite 도 줄마다 목록을 모두 찾는다. 묶음마다 조건에 맞는 줄이 있는지는 묶어 세면서 함께 센다(`count(*) FILTER`. `sql_approval.py:list_software_request_batches`). 목록의 열을 바깥 줄과 바로 견주는 `~exists()` 는 괜찮다(`sql_vulnerability.py:_not_made_up`).
  묶어 센 결과를 고른 줄에 조인하지 않고, 고른 줄에서 시작해 묶어 센 다음 이름을 잇는다. 통계를 낸 뒤 처음 나타난 값(처음 신청한 사람)으로 고른 줄은 PostgreSQL 이 하나로 어림해, 줄마다 모든 줄을 다시 센다(묶음 4만 개에서 새 신청자의 묶음 300개에 17초).
  같은 까닭으로 `table_of` 에는 조건에 맞는 줄만 골라 담고(담은 뒤에 거르면 몇 줄뿐이라고 어림한다) 담은 것에서 시작해 읽는다. 고를 때 쓴 조건을 다시 걸면 그 조건으로 고른 줄마다 담은 것을 처음부터 훑는다. 한 서버의 설치와 신청처럼 양쪽 모두 그런 값으로 고르는 것은 따로 읽어 파이썬에서 잇는다(`shown_requests`).
  조인하는 표의 한 열을 `IN (하위 질의)` 로 거르지 않고 그 조건의 표를 함께 조인한다. 두 열에 걸친 색인이 있으면 SQLite 가 하위 질의의 값과 바깥 줄을 모두 맞춰 본다(신청 1만 5천 건 × 묶음 1,500개에 6초). 파이썬에서 만든 목록(`one_of`)은 조인해도 옛 SQLite 에서 그대로라, 견주는 열의 형을 바꿔 그 색인을 쓰지 않게 한다(`shown_requests`).
  사용자처럼 이름만 붙이는 작은 표는 짝이 늘 있어도 바깥 조인으로 잇는다. 작은 표는 PostgreSQL 이 통계를 다시 내지 않아, 한 명일 때 낸 통계로 사용자마다 신청을 처음부터 훑는 순서를 고른다(45명에 40초).
  `table_of` 와 조인한 것을 전체 수(`count(*) OVER ()`)와 함께 한 쪽만 자를 때는 `MATERIALIZED` 표에 모은 다음에 자른다. 바로 자르면 앞의 몇 줄만 빨리 찾는 순서를 골라 끝까지 읽는 데 같은 일이 난다.
  신청처럼 많은 줄에서 `installed_packages` 의 제품을 `(source, name, arch)` 로 찾을 때는 그 줄을 `MATERIALIZED` 표에 먼저 모은다. PostgreSQL 은 세 열이 서로 관계없다고 보고 설치된 서버를 몇십 배 적게 어림해, 줄마다 그 제품이 있는 서버를 모두 훑는다. 모두 `rows_handled`(PostgreSQL)와 `steps_taken`(SQLite)으로 시험한다.
- **조회 라우트**: 정수 매개변수는 `api/params.py:DbInt` 나 `ge`·`le` 로 범위를 두고 날짜는 `parse_time` 으로 읽는다(범위가 없으면 PostgreSQL 에서 500. `test_input_bounds.py` 가 막는다). 서버 수만큼 커지는 목록은 `JSONResponse` 로 바로 돌려준다. 그대로 돌려주면 FastAPI 가 이벤트 루프에서 값마다 훑어 그동안 다른 요청이 멈춘다. 계속 쌓이는 표(변경 이력, 감사 기록)를 모두 내보낼 때는 `sql_query.py:read_all` 로 조금씩 읽는다(한꺼번에 읽으면 이력 30만 건에 500MB 를 쓴다).
- **여러 쿼리로 화면 하나를 읽을 때**는 `_snapshot()`(한 시점 읽기)을, 저장소 메서드 여러 개를 묶을 때는 `repo.snapshot()` 을 쓰고(읽기만 한다. 그 안에서는 취약점 판정처럼 설치를 모두 훑는 계산을 `_once` 로 함께 쓴다), 파이썬에서 만든 표를 쿼리에 넘길 때는 `table_of()` 를 쓴다. 한 요청이 DB 연결을 둘 쥐지 않는다(몰리면 서로 기다리며 멈춘다. `conftest.py:_one_connection_each` 가 막는다).
- **DB 오류의 값은 로그에 남지 않는다**: 엔진은 `hide_parameters=True` 로 만든다(비밀번호 해시와 암호문이 문장에 섞인다). 로그인·적재처럼 드문 오류를 500 으로 두지 말고 `db_errors.py` 에서 도메인 예외로 바꾼다.
- **삭제 순서(FK)**: 호스트 삭제·prune 은 events(→snapshots) → 자식 → snapshots → hosts. prune 은 남는 이벤트의 `snapshot_id` 를 먼저 NULL 로 만든다. `repo.prune` 은 그동안 수집이 막히지 않게 나눠서 커밋하므로 트랜잭션 안에서 부르지 않는다.
  담당자에게 할당됐거나 신청·승인 이력이 있는 서버는 먼저 막는다(409 `host_has_requests`). `close_requests=true` 를 받으면 할당과 처리 중인 신청·승인을 끝낸 뒤 지우고, prune 은 건너뛰고 그 수를 알린다. 확인은 `hosts` 행을 잠근 뒤에 한다.
- **수집 끊김**은 `domain.py:host_status` 하나로 정한다(`last_snapshot_at` 이 기준보다 오래됨). 통신만 되고 옛 자료만 오는 서버도 끊긴 것이다. 통신까지 끊겼는지(`last_seen`)는 상세의 `silent` 로 따로 준다. 보존 정리는 `last_seen` 을 쓴다.
- **DB 필드 암호화**(`repo/crypto.py`, `repo/protection.py`): 민감한 값을 담는 열은 `EncryptedText` 로 적는다. 옛 DB 의 변환과 키 교체가 저절로 따라온다. 이 열은 SQL 에서 견주거나 정렬하지 않는다(`TypeError`. 시험은 `tests/server/guard.py`). 견줘야 하면 평문 표시 열을 따로 둔다(`hosts.has_errors`, `host_ports.exposure`). 유일해야 하는 자산번호는 키 있는 HMAC 열(`asset_no_key`)로 견준다.
  키를 만들고 DB 를 암호화하는 것은 `serve` 뿐이다. 관리 명령은 키가 없거나 다르거나 아직 평문인 DB 면 아무것도 바꾸지 않고 2 로 끝난다.
- **화면**(`frontend/src/`): React 원본과 `make web`으로 빌드한 `server/web/frontend.js` 및 라이선스를 함께 반영한다. FastAPI가 정적 번들을 제공한다. 소스에 **`innerHTML`·`dangerouslySetInnerHTML` 금지**(`tests/server/test_ops.py`), CSP 는 `default-src 'self'`를 유지한다.
  화면 하나는 `<이름>-routes.jsx` 의 `view*` 함수 하나이고, 화면끼리는 import 하지 않는다(자산 상세만 자산 목록의 하위 주소라 `asset-routes.jsx` 가 부른다). `app.jsx` 는 주소와 화면을 잇고, 세션·권한·API 호출은 `session.js`, 화면의 이름과 메뉴·탭의 구성은 `menu.js`, 앱 틀은 `workspace.jsx`, 로그인은 `sign-in.jsx`, 이름표와 색은 `labels.jsx`, 시각은 `time.jsx`, 공통 HTML 표는 `ui-table.jsx`, 창은 `EditorDialog` 가 맡는다. 다른 화면으로 가는 링크는 `cells.jsx:link` 로 그린다(지금 역할이 열 수 없는 화면이면 글자만 남는다). 담당자에게 여는 화면은 `menu.js` 에서만 정한다(`session.js:canOpenScreen` 이 그것을 읽는다). 어디서나 같은 도우미는 필요한 파일이 직접 import 한다 — 객체로 묶어 props 로 넘기면 빠져도 오류 없이 `undefined` 가 되고 단추가 조용히 죽는다. 정의하지 않은 이름은 ESLint(`no-undef`)가 빌드에서 막는다(`make web-lint`). `style.css`는 `tokens.css`·`base.css`·`layout.css`·`components.css`를 불러오고, `index.html`이 그 뒤에 `redesign.css`(메뉴와 본문 배치)와 `table.css`(목록 표)를 불러온다. 뒤의 것이 이긴다. AdminLTE 4.10.2 CSS는 자체 호스팅한다. AdminLTE와 Bootstrap의 MIT 라이선스 및 출처·무결성 정보는 `server/web/vendor/`의 `LICENSE`와 `SOURCES.md`에 있다.
  토큰은 sessionStorage 에만 둔다. CSV 는 수식 주입(`=+-@`)을 막는다. 새 화면을 추가하면 브라우저로 실제 시나리오(악성 입력 포함)를 돌려 확인한다.
- **요청 본문**은 `BodyGateMiddleware` 가 토큰 → 선언한 길이 → 실제 받은 양 순서로 확인한 뒤 앱에 넘긴다. 상한은 `middleware.py:body_rules` 표 하나에서 정하고, 표에 없는 `/v1/` 경로는 유효한 토큰이 있어야 하며 1MiB 까지다. 관문은 HTTPException 을 던지고 바로 바깥의 ExceptionMiddleware 가 응답으로 바꾼다. 다 받지 않고 답하면 `LingeringCloseMiddleware` 가 남은 본문을 잠깐 받아 버린 뒤 닫는다(바로 닫으면 에이전트가 401·413 대신 연결 오류를 보고 같은 것을 계속 다시 보낸다). 등록에만 쓰는 토큰으로 보낸 수집은 본문을 읽기 전에 403 이다. `/healthz` 는 무인증이며 내부 오류를 노출하지 않고, 요청이 쓰는 DB 연결과 작업 스레드를 기다리지 않는다(기다리면 바쁜 서버가 죽은 서버로 보여 재시작된다).
- **수집 토큰의 몫**(`server/sender_limits.py`): 동시 3건·한 시간 300건(429), 값 200만 개(413), 하루 이벤트 10만 건(넘으면 상태만 바꾸고 `events_omitted` 하나를 남긴다. 프로젝트 의존성과 포트는 일반 사용자도 바꿀 수 있어 그 절반까지만 쓴다. `ChangeEvent.open_to_any_user`), 남아 있는 설치 10만 개(이번에 모으지 않은 source 까지 합해 넘으면 그 source 를 잊는다. 이름을 바꿔 가며 보내 쌓지 못하게 한다). 취약점 판정에 넘기는 양에도 한 서버의 몫이 있다(`sql_vulnerability.py:_made_up`. 판정은 버전 수 × 취약점 수로 는다). OSV 에 실제로 묻는 이름과 버전으로 세므로 `osv_question.py` 가 묻는 것을 바꾸면 함께 고친다. 서버 한 대를 빼앗은 사람이 그 토큰으로 메모리나 DB 를 채우지 못하게 한다. 공용 토큰은 접속 주소로 나누고 횟수는 세지 않는다.
- **접속 주소**는 `SWINV_TRUSTED_PROXIES` 에 적은 프록시의 머리글로만 정하고 `request.client` 에 담는다. 라우트에서 `X-Forwarded-*` 를 직접 읽지 않는다(`TrustedProxyMiddleware` 가 한다). uvicorn 의 프록시 해석은 항상 끄고 HTTP 해석기는 `h11` 로 고정한다(`httptools` 는 머리글의 크기를 막지 않는다). IPv4 를 담은 IPv6 주소(`::ffff:10.0.0.1`)는 어디서나 `common/net.py:parse_ip` 로 푼다.

- **예약 실행·긴 작업**: 오래 걸리거나 주기로 도는 일은 `jobs.py:Job` 으로 만들고 `main.py:schedules` 에 더한다. 스레드나 cron 을 따로 만들지 않는다. 결과는 `job_runs` 에 남아 개요와 지표에 보인다. 지우는 일은 기본으로 켜지 않는다. 밖으로 묻는 일 가운데 취약점 동기화만 기본으로 켠다(매일 03:00 Asia/Seoul, `feeds/schedule.py:DailySync`. 화면에서 바꾸고 `SWINV_FEED_SYNC_HOURS` 를 적으면 그것이 이긴다). 간격으로 도는 일은 `Schedule`, 정한 시각에 도는 일은 `Planned` 를 구현한다. 감사 기록은 정리하지 않는다.
- **토큰의 상태**는 저장하지 않고 `TokenRegistry.status_of` 한 곳에서 판정한다. 목록·알림·인증이 함께 쓴다.
- **키 교체**: 새 값은 언제나 지금 키로 쓰고 이전 키는 읽고 확인할 때만 쓴다. 암호문을 담는 새 항목은 이름을 `_enc` 로 끝내거나 `rotation.py` 에 더한다. 빠뜨리면 키를 바꾼 뒤 읽지 못한다(`EncryptedText` 열은 저절로 든다). `rotate-secrets` 는 나눠 커밋하고 자산번호의 색인과 키 확인값을 맨 끝에 바꾸므로, 끊기면 다시 돌리면 된다. 키 파일이 깨졌으면 새로 만들지 않고 멈춘다.
- **요청마다 할 일**은 미들웨어를 새로 만들지 않고 `RequestObserver` 를 구현해 `ObserverMiddleware` 에 더한다. 지표의 이름표에는 보낸 쪽이 지어낼 수 있는 값을 넣지 않는다(모르는 경로와 메서드는 `other`).
- **로그**의 형식은 `logs.py` 한 곳이다. 토큰·비밀번호·`Authorization` 을 로그 문구에 넣지 않는다. 가림(`_MASKS`)은 예외 문구에 섞여 온 것을 막는 두 번째 방어다.

## 검증 습관 (이 프로젝트에서 실제로 결함을 잡은 것)

- 새 가드는 **결함을 주입해 실제로 실패하는지** 확인한다. 살아남은 변이는 테스트가 그 경로를 안 타는 것이다 — 이미 여러 번 그랬다:
  `ValueError` 하위 예외를 `except ValueError` 가 삼켜 메타데이터 주소 차단이 무력화(`AiConfigError`), 길이 제한이 제어문자 제거 경로를 가림, urllib 은 POST+307 을 원래 따라가지 않아 리다이렉트 테스트가 동치 변이,
  동시성 테스트가 1회 시도로는 경합을 못 일으킴(연결을 데우고 25라운드 반복).
- 실제 환경에서만 드러나는 것들: 컨테이너의 빈 `/etc/machine-id`, Python 3.13 의 엄격한 인증서 검증(`basicConstraints/keyUsage` 없는 사설 CA 거부), PG 의 NUL, 의존 패키지가 함께 설치되어 이벤트가 늘어나는 것(정상).
  종단 검증(`scripts/e2e_docker.sh`)과 PostgreSQL 테스트를 생략하지 않는다.
- **종단 스크립트**(`scripts/e2e_{docker,ansible,k8s}.sh`)는 `scripts/e2e_lib.sh` 를 함께 쓴다. 검사는 `check`·`exits`·`says`·`same`, 준비는 `quiet` 로 적는다. 접근은 운영과 같은 구성(사설 CA → nginx 예시 설정 → 서버 → PostgreSQL)으로만, 설치는 서버가 만든 명령을 글자 그대로 실행한다. 실행마다 이름과 토큰이 달라 함께 돌려도 섞이지 않는다.
  함정: `! grep` 은 grep 의 오류(2)도 통과시킨다(`exits 1 … grep` 을 쓴다). systemd 컨테이너에는 machine-id 를 부팅 **전에** 넣는다. `docker rm` 은 익명 볼륨을 남긴다(`-v`). `docker inspect 이름` 은 같은 이름의 이미지도 찾는다(`docker container inspect`). 서버를 다시 띄우면 그 네트워크에서 도는 nginx 도 새로 만든다.

## 네트워크(IP·MAC·포트) 규칙

- **수집은 비특권·도구 비의존**: 포트는 `/proc/net/*` 를 `FileReader` 로 읽는다(`ss`·root 불필요, 컨테이너·최소 설치에서도 동작). 인터페이스만 `ip -j addr` 를 쓴다. **프로세스 이름은 수집하지 않는다**(root 없이는 일부만 보여 값이 들쭉날쭉 → 가짜 변경).
- **잡음 제거가 핵심이다**(실제 서버에서 관측): `veth*`, 루프백, 링크 로컬, 하루쯤마다 바뀌는 IPv6 임시 주소(RFC 8981), MAC·주소가 모두 없는 가상 장치(`gre0`·`ip6tnl0`…), UDP 임시 포트 범위, 연결된 소켓. 터널 장치의 `address` 는 MAC 이 아니라 끝점 IP 다 — **MAC 형식일 때만 MAC 으로 받는다**.
  fixture 만으로는 못 잡는다 — 컨테이너에서 실제로 돌려 보고 필터를 정했다. 새 필터를 넣으면 실제 환경 출력으로 확인한다.
- **diff 규칙**: IP 는 인터페이스를 가로질러 비교(이동·접두사 변경은 이벤트 아님), MAC 은 양쪽에 값이 있을 때만, 포트는 `(proto, port, bind)` 단위(루프백→전체 바인딩 변화를 놓치지 않는다).
  인터페이스·포트는 **각각 기준선**이다(`host_sources` 에 `network.interfaces`/`network.ports`): 에이전트를 올려 데이터가 처음 도착할 때 이벤트가 쏟아지면 안 된다. 실패한 수집기는 이전 상태를 유지한다(`collected` 에 없으면 동기화 금지).
- **노출 판정**(`common/net.py:bind_exposure`, `server/netview.py`)은 API 와 AI 리포트가 공유한다 — 따로 구현하지 않는다. 방화벽을 모르므로 "노출 확정"이라고 쓰지 않고 "후보"라고 쓴다.
- **IP 충돌 = 서로 다른 호스트**가 같은 IP. 한 호스트의 두 인터페이스가 같은 IP 인 것은 충돌이 아니다(`len({host_id})` 로 센다). `docker0` 처럼 서버 안에서만 쓰는 장치의 주소는 충돌·자산 연결·IP 제안·지역명에서 뺀다. 장치 이름의 정본은 `server/netview.py:_INTERNAL` 이고, `br0`·`vmbr0` 처럼 서버의 주소를 옮겨 단 브리지와 VPN 장치는 넣지 않는다.
- **정렬은 파이썬에서**: SQL `ORDER BY` 의 문자열 정렬은 DB 콜레이션마다 달라 PostgreSQL 과 SQLite 의 순서가 다르다(`"::"` vs `"0.0.0.0"`). 주소·포트는 IP 숫자값으로 정렬한다(`sql_query.py:ip_sort_key`·`bind_sort_key`).
- **수신 검증은 관대하게**: 거절하는 것은 신원(`host_id`·`hostname`·`collected_at`)이 틀린 스냅샷뿐이다. 나머지는 틀린 항목만 고치거나 버리고 그 수를 경고로 남긴다(항목 하나가 호스트 전체의 수집을 막지 않게). 구버전 에이전트(네트워크 필드 없음)는 계속 받는다 — `contracts/golden/snapshot.debian.v1-legacy.json`.
  수신 항목은 `api/intake.py:Item` 을 상속하고 필드의 제약이 곧 받는 규칙이다. 설명 값에는 `Mend.CUT`, 잘리면 다른 것을 가리키는 값에는 `Mend.BLANK`, 모르는 종류에는 `Mend.DEFAULT` 를 붙인다. 표시가 없으면 그 항목을 버린다. 상한은 항목을 읽기 전에 적용한다. 상한을 넘은 회차는 저장하되 이벤트를 만들지 않고 다음 온전한 회차를 기준선으로 삼는다.
  에이전트도 일부만 보냈고 **무엇이 빠졌는지가 회차마다 다르면** 수집기 이름을 `truncated` 에 적어 같은 처리를 받는다(`Partial(truncated=True)`. 지금은 프로젝트 의존성의 시간 한도(시간 때문에 뒤로 미룬 폴더를 남긴 채 개수 한도에 걸린 것도 든다)와 포트의 상한뿐이다). 이름순으로 늘 같은 곳에서 멈추는 한도에는 켜지 않는다 — 켜면 한 사용자가 자기 폴더를 채워 그 서버 전체의 이력을 끌 수 있다.
- 서버에 딸린 새 표는 `hosts.host_id` 를 외래 키로 가리키게 만든다. 호스트를 지울 때 함께 지울 표를 그 외래 키로 찾는다(`sql_hosts.py:_OWNED_BY_HOST`, `tests/server/test_host_removal.py` 가 강제).

## Windows 에이전트(C#, `windows-agent/`) 규칙

- **호스트에 .NET SDK 를 설치하지 않는다**(맥에는 없다). 모든 빌드·테스트·퍼블리시는 `windows-agent/build.sh`(Docker 의 `mcr.microsoft.com/dotnet/sdk:10.0`). 명령: `test` · `publish`(win-x64 단일 exe) · `publish-linux` · `contract` · `interop`.
- **결함 주입**은 `windows-agent/mutation.sh [이름 일부]`(SDK 컨테이너) 또는 `--local`(SDK 가 있는 곳). `mutate 이름 파일 원래코드 넣을코드` 한 줄이고 원래 코드는 그 파일에 정확히 한 번 있어야 한다. 기준 시험이 통과해야 시작하고, 살아남거나 적용되지 않은 결함이 있으면 1 로 끝난다. 수집기를 고치면 그 줄도 고친다(`tests/test_verification_scripts.py` 가 목록이 지금 코드와 맞는지 본다. 결함을 실제로 돌리는 일은 오래 걸려 CI 에 없다).
- 시험용 NuGet 은 `packages.lock.json` 의 버전과 해시로만 받는다. 올릴 때는 csproj 를 고치고 `dotnet restore -p:RestoreLockedMode=false` 를 돌린다.
- **BCL 만 사용**(`src/` 에 NuGet 의존성 0, 테스트만 xUnit). JSON 은 source generator(`SnapshotJsonContext`)로만 — 리플렉션 직렬화를 쓰면 트리밍 빌드에서 깨진다. `TreatWarningsAsErrors` 라 경고가 곧 빌드 실패다.
- **Python 에이전트와 같은 구조·의미**: `CollectorBase`(Run→Parse→Contribute 템플릿 메서드, 예외는 실패 결과로), `IPlatformProfile`, `SnapshotOrchestrator`, `SpoolingTransport`(오래된 순·영구 거절 격리), 같은 설정 키·종료 코드. 한쪽의 수집 규칙·필터를 바꾸면 **다른 쪽과 서버 diff 의미가 어긋나지 않게** 같이 고치고 `tests/test_csharp_contract.py` 로 확인한다.
- **계약은 공유 파일로**: `contracts/golden/*.json` 을 C# 테스트(`ModelsJsonTests`)가 왕복 비교하고, C# 이 만든 스냅샷(`build.sh contract` → `artifacts/`)을 Python 이 받아 이벤트까지 검증한다. JSON 키는 snake_case(`JsonNamingPolicy.SnakeCaseLower`), null 섹션은 `null` 로 내보낸다.
- **외부 접근은 인터페이스 뒤에**: `ICommandRunner`·`IRegistryReader`·`INetworkProbe`·`IHttpClient`(메서드를 받는 요청 하나). 로그는 `AgentLog` + `ILogSink`(콘솔·파일)로 남긴다. 테스트는 Fake(`Fakes.cs`)로 대체한다. 폴더 훑기는 `IDirectoryScanner` 뒤에 둔다. 외부 명령은 시스템 폴더의 절대 경로로만 실행한다(`ProcessCommandRunner` 가 나머지를 거부한다). 네트워크 수집은 PowerShell 대신 관리형 API(`SystemNetworkProbe`)라 Linux 컨테이너에서 **실제로** 검증된다 — 이것이 Windows 실기 없이 가능한 가장 강한 검증이다.
- **Windows 전용 API 는 `OperatingSystem.IsWindows()` 가드를 메서드마다 직접 둔다**(CA1416 이 람다 안의 가드를 인식하지 못해 루프로 쓴다). `[SupportedOSPlatform]` 를 붙이면 호출부 전체에 전파된다.
- **보안**: 리다이렉트 비추종(`AllowAutoRedirect = false`). `ca_file` 을 주면 그 CA 만 믿고, 호스트명·인증서 없음 오류는 언제나 거부한다. 토큰은 오류 메시지·`doctor` 출력·로그에서 가리되 문구를 자르기 **전에** 가린다(`Redactor`). 스풀 디렉터리는 Unix 에서 0700(Windows 는 `install.ps1` 의 ACL).
- Windows 의 인증서 사슬은 '끊김'을 인증서마다가 아니라 사슬 전체의 상태로만 알린다. 끊긴 곳은 마지막 인증서의 발급자다(Linux 에서는 드러나지 않는다).
- **클라이언트 인증서의 키**는 이름을 고정한 CNG 키에 담았다가 지운다(`Transport/Tls.cs:ClientCertificate`). PFX 로 바꿔 읽으면 실행마다 이름 없는 키 파일이 쌓인다.
- **본문은 `Expect: 100-continue` 뒤에 보낸다.** 큰 본문을 보내는 도중 서버가 413 을 주고 끊으면 .NET 은 응답을 읽지 못하고 연결 오류로 본다.
- **`doctor` 의 서버 점검은 `GET /v1/ingest/identity`** 다. 이 서버용 토큰이면 PASS, 다른 서버용이나 등록용이면 FAIL, 7일 안에 만료되면 WARN 이다. 서버에 아무것도 남기지 않는다.
- **Windows 실기 검증은 CI 가 한다**: `check.yml` 의 `windows` 작업이 Windows Server 2022·2025 에서 `dotnet test`, 게시, `scripts/e2e_windows_install.ps1`(설치·권한·업그레이드·mTLS·전송 실패·제거·화면이 만든 명령)을 돌린다. Windows 에서만 도는 코드를 바꾸면 이 결과를 보기 전에 "검증됨"이라고 쓰지 않는다. 아직 확인하지 못한 것: Windows Server 2016·2019, 도메인 가입 서버, FIPS 정책, 한국어 판, Ansible 의 WinRM 배포.
- **예약 작업의 실행 시각은 `Schedule.Service` COM 에서 읽는다**(`install.ps1:Get-LastRun`). 값마다 따로 묻는 것이라 시각 → 상태 → 결과 순으로 읽고, 결과가 267009(실행 중)면 끝나지 않은 것으로 본다. `Get-ScheduledTaskInfo` 는 Windows Server 2022 까지 `LastRunTime` 의 초 자리에 분을 넣어 돌려줘, 같은 분에 다시 시작한 실행을 알아보지 못한다.
- **`install.ps1`** 은 PowerShell 5.1 문법과 .NET Framework API 만 쓴다(`tests/test_install_ps1_validation.py` 가 막는다). 비 ASCII 문자가 있으므로 5.1 이 ANSI 로 읽지 않게 UTF-8 BOM 을 보존한다. 첫 수집과 정기 수집은 모두 `LOCAL SERVICE` 제한 권한의 예약 작업으로 실행한다. 예약 작업 명령은 모듈 함수라 스크립트의 `$ErrorActionPreference` 를 보지 못한다.
  시험은 Windows 에만 있는 네 함수(소유자·ACL)만 바꿔 넣고 나머지를 Linux 의 pwsh 로 그대로 돌린다. Linux 판에서는 SID·ACL 클래스가 `PlatformNotSupported` 다. 실제 적용은 CI 의 Windows 작업이 본다.
- 이 작업에서 실제로 잡힌 함정: 테스트 헬퍼가 상세 문구의 단어에 걸림(점검 이름 접두로 찾는다), `set -o pipefail` 의 `echo | grep -q` SIGPIPE(here-string 사용), 도달 불가 코드 경고가 변이를 컴파일 오류로 만듦(컴파일되는 형태로 변이를 쓴다), 호스트의 `rm -f dir/*` 가 안전 검사에 막힘(결과 파일은 덮어쓰기로 충분).

## 서버 등록(에이전트 배포·설치 명령) 규칙

- **명령은 서버가 만든다**(`server/api/enroll.py`). 화면은 받은 문자열을 보여 줄 뿐이다 — 테스트와 e2e 가 **반환된 명령을 그대로 컨테이너에서 실행**한다. 명령 모양을 바꾸면 `tests/server/test_enroll.py` 와 `scripts/e2e_docker.sh` 가 같이 깨져야 정상이다.
- **`base_url` 은 엄격한 정규식으로만 받는다**(셸 메타문자·공백·인증정보·쿼리·프래그먼트 금지)가 명령에 그대로 들어가기 때문이다. 값을 넣는 곳마다 인용한다: sh 는 `shlex.quote`, PowerShell 은 `ps_quote`(작은따옴표 `'`→`''`). 둘 다 테스트가 인용을 왕복 검증한다.
- **설치 무결성**: 부트스트랩(Linux 는 python3, Windows 는 `System32` 의 powershell 만 쓴다)에서 설치 스크립트의 SHA-256을 검사한 뒤 실행한다. 부트스트랩은 ASCII 로만 적는다(터미널의 인코딩이 달라도 붙여 넣은 명령이 깨지지 않게). 설치 스크립트는 에이전트를 별도 SHA-256으로 확인한다. Ansible은 컨트롤러의 설치 스크립트를 복사하고, 공개키를 설정하면 서명된 목록으로 두 파일을 검증한다.
- **설치 스크립트의 순서**: 받은 파일 확인과 토큰 교환이 끝난 뒤에야 설치된 것을 바꾼다. 다시 실행하면 **지정한 것만** 바꾼다. 등록 토큰은 대상에 남기지 않는다. 두 설치 스크립트의 종료 코드와 뜻은 같다.
- **토큰 전달**: 생성하는 명령에는 토큰 파일 경로만 넣는다. 공용 토큰 조회(`include_token`)는 관리자만 가능하며 토큰을 별도 응답 필드에 담는다. 수집 토큰의 `host_id`는 서버에서 적재 전에 확인한다. `SWINV_REQUIRE_SCOPED_INGEST`(기본 true)가 꺼져 있지 않으면 호스트 ID 없는 수집 토큰은 수집을 보낼 수 없고 등록에만 쓴다.
- **등록 토큰 교환**(`server/enrollment.py`, `POST /v1/enroll`): 등록 토큰은 그 호스트에 고정된 만료 없는 수집 토큰으로 한 번만 바뀐다. 한 번이라도 쓴 토큰(`last_used_at`)이나 관리자가 발급한 토큰이 있으면 409 이고, 관리자가 회수해야 다시 등록할 수 있다. 발급만 되고 쓰이지 않은 토큰은 응답을 잃은 설치로 보고 회수 후 다시 내준다. 그래서 **첫 사용 기록은 실패하면 안 된다**(`TokenRegistry.note_use`). 에이전트와 설치 스크립트는 새로 받은 토큰을 저장하기 전에 쓰지 않는다. 만료 없는 토큰은 호스트에 고정된 수집 토큰만 인정하고, 토큰과 DB 의 만료가 다르면 거부한다.
- **배포 파일은 허용 목록(고정 파일명)**(`server/agents.py`): `/download/{pyz,exe,SHA256SUMS}`·`/install/{linux.sh,windows.ps1}` 만, 무인증. 설치 스크립트는 `/download` 로는 나가지 않는다. 허용 목록은 `AgentCatalog` 와 라우트에 **이중으로** 있다(한쪽만 지우면 동작이 같다 — 의도된 방어 중복). 해시는 mtime·크기가 바뀌면 다시 계산한다.
- **화면의 '방금 등록'은 화면을 연 때의 커서**(`GET /v1/enrollment/hosts`)로 판정한다. 시계도 전체 호스트 목록도 쓰지 않는다. 브라우저·서버 시계를 비교하면 시계가 어긋날 때 틀리고, 목록은 서버가 많으면 몇 초마다 수십 MB 다. 커서는 방문 기록(`history.state`)에 적어 돌아오거나 새로 고쳐도 이어서 세고, 하루가 지나면 다시 받는다(옛 커서는 스냅샷을 정리한 뒤 모든 서버를 새것으로 보이게 한다).
- **Dockerfile 은 멀티스테이지**: `winagent`(.NET SDK, `WITH_WINDOWS=0` 으로 건너뜀) → 서버. 서버 이미지는 `.pyz` 를 `scripts/build_agent.py` 로 빌드하고 설치 스크립트를 `/opt/swinventory/agents` 에 둔다. `scripts/prepare_agents.py`(`make agents`)는 개발용 같은 구성이다.
- **테스트 인프라 함정**: MCR 의 PowerShell 이미지는 amd64 위주라 Apple Silicon 에서 에뮬레이션(qemu)으로 **세그폴트**가 난다 → `tests/tools/pwsh.Dockerfile`(네이티브 .NET SDK 위에 PowerShell 도구 설치, `make pwsh-image`)를 쓴다. 이미지가 없으면 PowerShell 테스트는 건너뛴다.
- 이 작업에서 실제로 잡힌 결함: `-DownloadOnly` 가 Linux 에서 `$env:ProgramFiles`(null) 때문에 시작도 못 함(Windows 전용 상수를 분기 뒤로), 화면이 브라우저 시계와 서버 시각을 비교(→ 호스트 ID 집합), PowerShell 쪽 불일치 파일 삭제를 테스트가 확인하지 않음(임시 폴더 잔여물 단언 추가).

## Ansible 배포(`deploy/ansible/`) 규칙
- **토큰은 argv·로그에 두지 않는다**: 0600 임시 파일 + `--token-file`, 임시 디렉터리는 `always` 블록에서 삭제. e2e 가 `-vvv` 로그와 대상에서 실행된 프로세스의 인자를 본다. (`copy` 의 `content` 는 Ansible 이 이미 마스킹해 `no_log` 를 빼도 e2e 가 통과한다 — 동등 변이, 방어 중복이므로 유지.)
- **멱등이 계약**: 등록 토큰은 지문에 넣지 않는다(대상에는 교환한 토큰만 있다). 토큰이 회수된 서버는 `swinv_force=true` 로 다시 등록한다. 해시가 같으면 changed=0, 이미 제거된 서버에 제거를 다시 해도 changed=0 — 제거 블록 *전체*를 "제거 필요"(설치 파일 있음 또는 purge+설정 디렉터리 있음)로 감싼다(블록 안의 임시 디렉터리·다운로드가 changed 를 만든 실제 결함이 있었다).
- 역할 내부 register·set_fact 는 `swinventory_` 로 시작하고, 공개 변수는 `swinv_*` 다(`.ansible-lint` 가 접두어 규칙만 skip). task 이름은 대문자로 시작.
- 서버 URL 은 안전 문자만 허용(PowerShell 명령에 보간되므로 따옴표·공백·`$`·`;` 불가).
- 검증 `make ansible-e2e`(`scripts/e2e_ansible.sh`): Windows 는 실행 불가(정적 lint 까지). `win_shell` 에 `{% if %}` 와 따옴표가 섞인 명령을 바로 적으면 깨지므로 `vars` 로 넘긴다.

- **화면 JS 함정**: 문자열에 끼운 값(`${값}`)이 비면 `null`·`undefined` 가 글자로 보인다(자식 자리의 빈 값은 React 가 그리지 않는다). `tests/ui/test_ui_ux.py` 가 모든 화면을 두 토큰으로 돌며 그런 글자가 없음을 단언한다.

## 자산 관리·장비 정보 규칙
- **연결은 저장하지 않고 읽을 때 계산한다**(`server/assetview.py` 순수 로직). 우선순위 명시>시리얼>호스트명>IP, 단계마다 '자산·호스트 양쪽에서 유일하게 맞는 쌍만' 연결한다 — **모호하면 연결하지 않는다**. 명시 연결 `assets.host_id` 는 FK 가 없다(호스트가 삭제돼도 대장은 남고 다시 수집되면 이어진다). 지금 없는 호스트는 `missing_host` 로 알려 주고, 호스트가 있는지는 연결을 **새로 지정할 때만** 검사한다. IP 는 시리얼이나 호스트명이 서로 다르면 근거가 아니다.
- **저장 규칙은 `assetledger.py`(한 건과 CSV 가 같이 쓴다), CSV 열과 고친 칸 판정은 `assetcsv.py`.** 대장 열과 수집값(`collected_*`) 열을 섞지 않는다. 내보낸 파일을 그대로 올리면 변경이 0건이어야 한다. 수식 주입을 막는 `'` 는 `csvutil.unguarded` 로 되돌린다.
- **대장을 바꾸는 코드는 `repo.asset_transaction()` 안에서 읽고 검사하고 쓴다.** 밖에서 읽은 대장으로 검사하면 동시에 온 요청 때문에 VM 의 상위 장비가 VM 이 되거나 지워진 장비를 가리킨다. 새 자산의 `revision` 은 등록한 시각에서 시작한다(1 로 되돌리면 예전 파일이 다시 등록한 자산을 덮는다).
- **정/부 담당자는 자산 메타데이터**(`primary_owner`, `secondary_owner`)로 각 128자 이하 문자열을 관리자 입력으로 저장한다. 계정 연결·수집 경로를 만들지 않으며 에이전트 재수집이 덮지 않는다. 자산 PUT 은 전체 교체라 필드 생략은 빈 값이고, 목록 검색·CSV 와 연결 호스트 상세 asset view 를 함께 갱신한다. 기존 SQLite/PostgreSQL `assets` 테이블에는 값 보존·반복 안전한 migration 을 적용한다.
- **근거가 없으면 `unknown`**(물리로 단정 금지). 시리얼 자리표시자(`To Be Filled By O.E.M.`, 0 만, `FFFFFFFF` …)는 비교·표시에서 제외. 규칙은 `common/hardware.py`(Python)와 `Collectors/Hardware.cs`(C#)에 **이중 구현**이며 `contracts/hardware-vectors.json` 공유 벡터로 맞춘다(한쪽만 바꾸면 양쪽 테스트가 깨진다 — 벡터가 선행 점 FQDN 결함을 실제로 잡았다).
- **장비 정보는 부가 정보다**: 수신 모델이 값을 고치거나 비우고 받는다(길이 초과·알 수 없는 kind → `unknown`). 값 하나가 호스트의 커널·소프트웨어 수집을 막으면 안 된다. 실패한 `hardware` 수집기는 이전 값을 건드리지 않는다.
- **시리얼(Linux)**: 에이전트는 root 가 아니라 `product_serial` 을 못 읽는다 → `install.sh`(root)가 `/etc/swinventory/dmi_serial` 에 저장, 에이전트는 직접 읽기 → 저장 파일 순으로 본다. 다시 설치할 때는 쓸 만한 값을 읽었을 때만 바꾼다(저장된 값을 자리표시자로 덮지 않는다). e2e 는 `--dmi-serial-file` 로 가짜 시리얼 파일을 넘겨 이 경로를 끝까지 검증한다(Docker Desktop VM 에는 읽을 수 있는 DMI 시리얼이 없다).
- 컨테이너는 호스트 DMI 를 그대로 읽는다 → `systemd-detect-virt` 가 없는 이미지도 `/.dockerenv`·`/run/.containerenv` 표식으로 `container` 판정(도구가 '아님'이라 답하면 표식은 보지 않는다).
- 다른 목록에 붙는 열은 `AssetService.annotate` 한 곳이다. **테스트의 `all(...)` 은 빈 목록에 항상 참** — 이벤트가 있는 상태를 먼저 만들고 `assert ev` 를 둔다(이벤트 자산 열 변이가 이 장식 테스트로 살아남았다).
- 검증 스크립트 함정: BSD `sed -i` 는 확장자 인자가 필요(`sed -i ''`), 데모 DB 는 실행마다 다시 시드한다(중단된 실행의 `V-7777` 이 다음 실행을 깼다), 다른 프로젝트의 Postgres 가 55433 을 쓸 수 있다(`SWINV_TEST_DB_URL` 은 빈 포트로).

## 컨테이너·쿠버네티스 규칙
- **root 코드는 `deploy/agent/containers-helper.sh` 뿐이다**: 고정된 조회 명령만 실행해 **원본 출력**을 `/var/lib/swinventory-helper`(setgid `root:swinventory 2750`)에 쓴다. **JSON 해석·화이트리스트는 전부 비특권 에이전트**(`agent/collectors/containers.py`)에 둔다. 헬퍼에 파싱·분기를 늘리지 않는다. 컨테이너 환경변수·마운트는 가져오지 않고 kubeconfig 는 `server:` 줄만 뽑는다. crictl 의 원본에는 kubelet 이 붙인 라벨과 주석(preStop 명령줄 포함)이 섞이며, 에이전트가 파드 이름과 네임스페이스만 꺼내 보낸다.
- 헬퍼는 **해시로 고정된 `.pyz` 안**에 들어 있고 `install.sh` 가 거기서 꺼낸다(별도 다운로드 = 무결성 구멍). `scripts/build_agent.py` 가 읽는 파일은 `Dockerfile` 이 COPY 해야 한다 — 어기면 서버 이미지 빌드가 깨진다(`tests/test_build_agent.py` 가 COPY 원본 경로를 해석해 강제한다. 최상위 디렉터리만 비교하는 첫 구현은 `COPY` 를 지워도 통과했다 — 가드는 주입해서 확인한다).
- **클러스터 키는 CA 인증서 해시**다(API 주소 X — k3s 는 전부 127.0.0.1). 해시는 공개 정보다. 읽지 못하면 `cluster_id=""`(클러스터 미확인).
- **컨테이너 수집 상태**는 런타임마다 따로 적는다(`crictl=ok docker=failed`). 실패한 런타임은 지난 결과를 남기고 부분 수집으로 알린다(빼고 보내면 서버가 그 컨테이너들을 제거된 것으로 본다). 모두 실패·갱신 중·오래된 파일은 오류다. 헬퍼 미설치와 런타임이 하나도 없는 서버(`none`)는 적용 대상 아님(`disabled`)이다. 명령도 없고 소켓을 연 프로세스도 없을 때만 제거된 런타임이다 — 데몬이 사라져도 소켓 파일은 재부팅까지 남는다. 런타임이 성공적으로 반환한 빈 목록만 현재 컨테이너가 0개라는 의미다. 에이전트는 헬퍼가 게시한 회차의 상태가 결과를 읽는 도중 바뀌었는지 확인한다.
- **변경 이력은 이미지(저장소) 단위만**(`ImageDiffer`): 파드 이름·컨테이너 ID 는 재시작마다 바뀐다. 종료(exited)된 컨테이너는 실행 중 이미지가 아니다. 처음 성공한 회차는 기준선, 수집 실패 회차는 이전 값을 건드리지 않는다.
- 컨테이너의 숫자와 그 숫자를 눌러 여는 목록은 `server/containerview.py:select` 하나로 고른다. 따로 세면 둘이 어긋난다.
- 서버마다 행이 수십 개인 목록(포트·컨테이너)은 서버별 수(`/v1/network/port-hosts`, `/v1/container-hosts`)를 먼저 받고 내용은 펼친 서버의 것만 받는다(`CollectionGrid` 의 `itemsOf`).
- 테스트 데이터는 **진짜 k3s·Docker 에서 헬퍼를 돌려 얻은 출력**이다(`tests/fixtures/containers/`). 최신 containerd 는 `image.image` 에 sha 를, 읽을 수 있는 이름은 `userSpecifiedImage` 에 둔다(옛 버전은 반대). 고정 데이터에 이미지 목록 파일이 있어서 `userSpecifiedImage` 를 안 읽어도 통과했다 — 목록이 없는 경우를 따로 시험한다.
- 파드 수 ≠ 컨테이너 수(사이드카). 테스트 데이터가 파드당 1컨테이너이면 둘을 섞는 결함이 살아남는다.
- 검증 환경: Docker 가상 디스크가 100% 가 되면 PostgreSQL 이 unhealthy 로 떠서 e2e 가 실패한다. 수상하면 `docker run --rm alpine df -h /` 부터 본다. 원격 설치 스크립트를 `curl | sh` 로 실행하는 검증은 하지 않는다(k3s 는 공식 이미지에서 바이너리만 꺼낸다).

## 화면 UX 규칙(`tests/ui/test_ui_ux.py` 가 실제 브라우저로 강제)
- **업무 단위 화면**: 내 계정(`/accounts`)·사용자 관리(`/users`)·API 토큰(`/tokens`)을 분리한다. 목록이 기본이고 추가/편집/회수는 네이티브 dialog로 수행한다. 저장 후 전체 `render()`를 호출해 다른 입력을 지우지 않는다. 계정 편집은 변경 감지·취소, 토큰 회수는 이름·영향 확인이 필수다.
- **탐색·초안**: 데스크톱은 왼쪽의 여덟 메뉴와 본문 위의 하위 탭(담당자는 네 메뉴), 900px 이하에서는 메뉴 버튼·Escape로 닫는 탐색을 쓴다. 메뉴 검색(Ctrl+K)은 하위 화면까지 찾는다. 새 화면은 `menu.js` 의 메뉴 하나에 탭이나 딸린 화면으로 넣는다. 서버 상세의 탭은 주소의 `section=` 에 두고, 탭마다 그 내용을 모은 수집기의 실패와 끊김을 함께 알린다. 서버는 처음에는 접고 같은 경로의 검색/필터 갱신에서는 host_id별 열림을 유지한다. 폼 초안은 탭 메모리의 비밀 아닌 필드만 보관한다. 비밀번호·JWT를 초안/sessionStorage에 추가하지 않는다(인증에 쓰는 JWT의 기존 TOKEN_KEY는 별도 계약).
- **역할 인지**: 로그인 때 `/v1/whoami` 로 역할을 받아 헤더에 표시하고, 조회 토큰이면 관리자 전용 컨트롤을 **미리 비활성화**한다(이유는 `title`·안내문, 403 문구는 상수 `ADMIN_ONLY` 하나). 이것은 편의다 — **권한 검사는 서버가 한다**(UI 를 우회해도 403).
- **390px 에서 어느 화면도 가로로 넘치지 않는다**, 이름 없는 입력 0, 라이트·다크 모든 글자 대비 ≥ 4.5, 분포 막대는 `<button>`, `aria-current`·`document.title`·h1 초점 이동, 결과는 `role=status`/`alert`.
- **CSV 는 화면에 보이는 조건 그대로**(필터·검색어를 서버 `q` 등으로 보낸다). 화면 검색을 클라이언트에서만 하면 CSV 와 어긋난다.
- 공통 표는 `ui-table.jsx`의 `SortableGrid`를 사용한다. 정렬 가능한 열은 `sort` 접근자와 `aria-sort`를 제공한다. 긴 표에서는 높이 제한 스크롤과 고정 머리글을 쓴다. `.mono`에는 `break-word`를 적용해 열의 최소 너비를 유지한다.
- 목록의 검색칸은 `GridSearch` 를 쓴다(서버가 받는 200자를 여기서 정한다). 창(`EditorDialog`)은 Escape 를 문서의 `keydown` 에서 직접 받는다 — Chromium 은 이어서 누르면 `cancel` 을 막아도 창을 닫아, 한 번만 보이는 토큰이나 쓰던 글을 잃는다. 창 안에서 Escape 를 따로 쓰는 칸은 `preventDefault` 를 부른다.
- `[hidden]{display:none!important}` 가 필요하다 — `display:flex` 같은 규칙이 `hidden` 속성을 이긴다(테스트가 실제로 잡았다). 비 ASCII 토큰은 `fetch` 헤더에서 TypeError 가 나 '서버 연결 실패'로 오표시되므로 먼저 잘못된 토큰으로 판정한다.
- UI 테스트는 playwright 와 브라우저(Playwright 의 Chromium 이나 시스템 Chrome)가 없으면 건너뛴다. 새 화면의 시험은 상태마다 `tests/ui/checks.py:assert_usable` 로 넘침·이름·대비·새는 값을 함께 본다.
  시험이 붙잡은 요청은 `wait_until(page, lambda: held)` 로 온 것을 보고 꺼낸다. 창을 닫고 글쇠나 스크립트로 이어 갈 때는 `dialog_removed` 로 기다린다(Chromium 은 `close` 를 다음 화면 갱신 때 보낸다). 어겨도 대개 통과하다가 CI 에서 가끔 실패한다.
- **표 행은 최대 2줄**: 자산번호 칸 전체를 nowrap 으로 두지 않는다(불일치 배지가 붙은 한 행이 열 전체를 넓혀 OS 열이 66px 로 눌리고 행이 5줄이 됐다) — 링크만 `.nobreak`, OS·자산 칸은 `min-width: 11em`, 태그 칩은 칩 단위 nowrap.
- 표 칸의 긴 이름은 `.one-line` 으로 줄이고 전체를 볼 곳(`title`, 상세, 창)을 둔다. 표의 시험에는 실제 길이의 ID(32·36자)와 이름을 쓴다.
- 감사 기록에 새 동작·대상·항목을 남기면 `labels.jsx` 의 `AUDIT_*` 에 이름을 더한다(`tests/server/test_audit.py` 가 강제).
- 저장하지 못한 채 닫으면 뒤의 목록을 다시 읽을 창은 `ActionFormDialog` 의 `reread` 를 쓴다. 처리되고 답만 잃었거나 다른 사람이 먼저 바꾼 것일 수 있다.
  제자리에서 다시 읽는 목록은 답을 `latest.js:useLatest` 로 받는다. 늦게 온 앞의 답이 방금 저장한 것을 저장하기 전으로 되돌린다.
- 행에 단추가 있는 표에는 `rowKey` 를 준다(행에 `id` 가 있으면 그것을 쓴다). 행을 순서로 구별하면 처리한 행이 사라진 뒤 초점이 다음 행의 단추에 남아, Enter 한 번에 다른 것을 처리한다.
- **640px 이하에서는 `.scroll.tall` 높이 제한·고정 머리글을 끈다**(폰에서 표 안 세로 스크롤 = 스크롤 갇힘).
- **초점은 경로가 바뀔 때만 h1 로**: 같은 경로에서 쿼리만 바뀌면(필터 select 등) 다시 그린 뒤 같은 컨트롤에 초점을 돌려준다.
- **창은 하나씩 연다**(`workspace.jsx:showDialog`): 열려 있는 동안 또 여는 것은 늦게 온 답이라 버린다. 답을 받은 뒤에 여는 창은 누른 단추가 아직 화면에 있을 때만 연다(`opener.isConnected`). 로그인과 그 뒤의 첫 단계 화면은 뒤로 가기로 주소만 바뀌면 다시 그리지 않는다(`app.jsx:door`). 다시 그리면 입력하던 것과 한 번만 보이는 복구 코드가 사라진다.
- 이벤트의 시작일·종료일은 **로컬 자정의 UTC 시각(`…Z`)** 으로 보낸다(시간대 없는 값은 서버가 UTC 로 본다). 종료일은 그날을 포함하므로 다음 날 자정이다. IP 목록 `q` 는 자산번호도 찾는다.



## OpenAPI·MCP 규칙
- REST 인증은 `auth.py`의 Bearer 보안 의존성·권한 검사가 정본이다. `openapi.py`는 의존성에서 역할을 읽고 문서화한다. 문서에만 인증을 표시하거나 기존 401/403 동작을 바꾸지 않는다.
- `server/mcp.py`는 명시적 GET 허용 목록과 OpenAPI 쿼리 스키마를 사용한다. 임의 URL·경로 보간·관리자 토큰 대입·쓰기 도구를 추가하지 않는다. 원래 요청 토큰으로 같은 앱의 REST를 호출해 필터·소유·충돌 판정을 공유한다.
- MCP는 무상태 Streamable HTTP이고 세션에 인증 결과를 캐시하지 않는다. 요청별 JWT 검증·회수 반영·Origin 검사·입력/출력 상한·안전한 오류를 유지한다. SDK 업그레이드 시 `tests/server/test_integrations.py`의 공식 클라이언트 초기화와 도구 호출을 확인한다.
