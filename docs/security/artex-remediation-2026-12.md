# Artex 연계 Swinventory 취약점 조치 보고서

작성일: 2026-12-08 (Asia/Seoul)

## 범위와 결과

Artex에 등록된 Swinventory 관련 항목을 기준으로 수정 사항을 정리했다. 아래 변경은 저장소에 반영하고 로컬 보안 실습 환경에 배포했다. 이 보고서에는 재현에 필요한 비밀값이나 외부 전송 페이로드를 포함하지 않는다.

| Artex 항목 | 취약점 | 조치 |
| --- | --- | --- |
| #1 | API 문서 및 스키마 노출 | 서버 진입점은 `SWINV_API_DOCS_ENABLED=1`을 명시한 경우에만 Swagger, ReDoc, OpenAPI를 제공한다. 기본 설정은 비활성이다. |
| #2 | 잘못된 JSON으로 로그인 시도 제한 우회 | `/v1/auth/login`은 요청 본문을 파싱하기 전에 원격 주소별 시도를 기록·제한한다. 잘못된 JSON도 제한 횟수에 포함된다. |
| #3 | 로그인 사용자명 존재 여부의 시간 차이 | 계정이 없거나 비활성인 경우에도 더미 PBKDF2 검증을 수행하고, 동일한 실패 응답과 사용자명별 시도 제한을 적용한다. |
| #10 | AI 설정 SSRF 및 저장 API 키의 외부 전송 | 저장과 연결 테스트에서 모두 엔드포인트 호스트 허용 목록을 검증한다. 기본 허용 호스트는 공식 API이며, 그 외 호스트는 운영자가 `SWINV_AI_ENDPOINT_ALLOWLIST`에 정확히 등록해야 한다. |
| #16 | 에이전트 등록 과정의 HTTP 토큰 전송 | 등록 명령의 서버 URL을 HTTPS로 제한했다. HTTP 주소는 거부한다. |
| #17 | 제어문자 정규화로 기존 `host_id`와 일치 | 식별자 정규화 전에 `host_id`의 C0 및 DEL 제어문자를 거부한다. |
| #18 | 다른 사용자의 소프트웨어 요청 존재 여부 노출 | 중복 요청 검사를 요청자 범위로 제한해, 다른 사용자의 활성 요청이 제출 결과를 통해 드러나지 않게 했다. |

## 배포 및 확인

- Swinventory 이미지를 다시 빌드하고 로컬 실습 컨테이너를 재생성했다. 확인 당시 컨테이너 상태는 `healthy`였다.
- 최초 조치 당시에는 테스트나 취약점 재현 스캔을 실행하지 않았다.
- Artex 취약점 레코드 상태는 이 보고서 작성 시점에 `Fixed`로 변경하지 않았다.

## 재검증 — 2026-12-08

- 다음 Swinventory 회귀 테스트 묶음에서 **167 passed**를 확인했다: `test_enroll`, `test_ai`, `test_accounts`, `test_ingest`, `test_nul`, `test_software_request_batches`. Starlette TestClient deprecation 경고 1건이 있었으며 테스트 실패는 없었다.
- malformed JSON 로그인 요청이 IP별 시도 제한에 포함되는지, 잘못된 AI 주소 `http://172.22.0.3:9998` 거부, `host_id`의 NUL 접미 거부, 타 사용자 중복 신청과 독립 신청 처리를 테스트했다.
- 실행 중 API에서 `/docs`, `/openapi.json`, `/redoc`은 모두 404였다. 사설 AI 주소 저장은 422로 거부됐고, AI 설정의 전후 응답은 동일했다. HTTP 에이전트 등록 URL도 422로 거부됐다.
- 라이브 검증은 설정을 저장하지 않았으며 Artex 취약점 레코드 상태도 변경하지 않았다.

## 관련 소스

- API 문서 기본값: `src/swinventory/server/main.py`
- 로그인 제한 및 검증: `src/swinventory/server/api/accounts.py`, `src/swinventory/server/accounts.py`
- AI 엔드포인트 정책: `src/swinventory/server/ai/config.py`
- HTTPS 등록: `src/swinventory/server/api/enroll.py`
- 호스트 식별자 검증: `src/swinventory/server/api/models.py`
- 소프트웨어 요청 중복 범위: `src/swinventory/server/repo/sql.py`
