.PHONY: test test-pg lock web build-agent agents up down demo windows-test windows-publish windows-e2e pwsh-image ansible-e2e k8s-e2e
PY ?= .venv/bin/python
DEMO_PORT ?= 8000

test:            ## 전체 테스트(SQLite)
	$(PY) -m pytest -q

test-pg:         ## PostgreSQL 로 서버 테스트 (SWINV_TEST_DB_URL 필요, DB 이름에 test 포함)
	SWINV_TEST_DB_URL=$(SWINV_TEST_DB_URL) $(PY) -m pytest -q tests/server

LOCK = uv pip compile --generate-hashes --no-emit-package swinventory --custom-compile-command "make lock" -q $(if $(UPGRADE),--upgrade)
lock:            ## requirements/*.txt 갱신(uv 필요). 새 버전으로 올릴 때는 make lock UPGRADE=1
	$(LOCK) --universal --python-version 3.14 pyproject.toml --extra server --extra postgres -o requirements/server.txt
	$(LOCK) --universal --python-version 3.14 pyproject.toml --extra server --extra postgres --extra dev --extra ui-test -o requirements/dev.txt
	$(LOCK) --universal --python-version 3.14 --resolution lowest-direct pyproject.toml --extra server --extra postgres --extra dev -o requirements/lowest.txt
	echo 'setuptools>=80' | $(LOCK) --universal --python-version 3.14 - -o requirements/build.txt
	echo pytest | $(LOCK) --python-version 3.9 - -o requirements/agent.txt

web:             ## React 프런트엔드 빌드
	npm --prefix frontend ci
	npm --prefix frontend run build

build-agent:     ## dist/swinventory-agent.pyz (대상 서버에는 python3 만 있으면 된다)
	$(PY) scripts/build_agent.py

up:              ## 서버 + PostgreSQL 기동 (.env 필요)
	docker compose up -d --build

down:
	docker compose down

agents:          ## 서버가 배포할 에이전트·설치 스크립트 디렉터리 dist/agents (SWINV_AGENT_DIR)
	$(PY) scripts/prepare_agents.py

demo: agents     ## 임시 DB에 가상 인벤토리·승인 시드 생성, 로컬에서만 기동
	@set -eu; umask 077; \
	  demo_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/swinventory-demo.XXXXXX"); \
	  demo_db="sqlite:///$$demo_dir/inventory.db"; \
	  PYTHONPATH=src $(PY) scripts/seed_demo.py --db "$$demo_db" --approval-demo; \
	  SWINV_AGENT_DIR=dist/agents SWINV_INGEST_TOKENS=demo-ingest SWINV_DB_URL="$$demo_db" SWINV_SECRET_FILE="$$demo_dir/secret.key" \
	    SWINV_READ_TOKENS=demo SWINV_ADMIN_TOKENS=demo-admin SWINV_STALE_AFTER_HOURS=12 SWINV_REQUIRE_SCOPED_INGEST=false \
	    SWINV_ADMIN_USERNAME= SWINV_ADMIN_PASSWORD= SWINV_JWT_SECRET= OPENAI_API_KEY= \
	    $(PY) -m swinventory.server serve --host 127.0.0.1 --port $(DEMO_PORT)

windows-test:    ## C# Windows 에이전트 xUnit (Docker 의 .NET SDK 사용, 호스트 SDK 불필요)
	windows-agent/build.sh test

windows-publish: ## windows-agent/artifacts/win-x64/swinventory-agent.exe (self-contained 단일 파일)
	windows-agent/build.sh publish

windows-e2e:     ## C# 클라이언트 ↔ 실제 서버, Linux 트리밍 바이너리 doctor 실행 검증
	scripts/e2e_windows_agent.sh

pwsh-image:      ## install.ps1 의 다운로드·해시 검증 테스트용 PowerShell 이미지(swinv-pwsh)
	docker build -t swinv-pwsh -f tests/tools/pwsh.Dockerfile tests/tools
ansible-e2e:     ## Ansible 역할 ↔ 실제 Linux 컨테이너(SSH) 배포·멱등·제거 검증
	scripts/e2e_ansible.sh
k8s-e2e:         ## 진짜 k3s 노드에 에이전트+root 헬퍼를 설치해 클러스터·파드·권한 분리 검증
	scripts/e2e_k8s.sh
