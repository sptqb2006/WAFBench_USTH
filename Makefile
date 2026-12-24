# ==============================================================================
# WAFBench Automation Makefile
# ==============================================================================

SHELL := /bin/bash
COMPOSE := docker compose
CLI_RUN := HOST_PWD="$(CURDIR)" $(COMPOSE) --profile cli run --rm wafbench-cli

.PHONY: help build-cli tui cli up down restart status reset doctor mode-detection mode-blocking profile-c0 profile-c1 reload-waf logs test clean up-juiceshop up-wordpress switch-express switch-juiceshop switch-wordpress gotestwaf-local

help:
	@echo "======================================================================"
	@echo "WAFBench CLI - Infrastructure & Experimentation Control (Docker-First)"
	@echo "======================================================================"
	@echo "  make up             - Build & launch all 7 services + wafbench-cli image"
	@echo "  make build-cli      - Build self-contained wafbench-cli Docker image"
	@echo "  make tui            - Launch interactive Textual TUI inside Docker"
	@echo "  make cli            - Launch classic Rich CLI menu inside Docker"
	@echo "  make down           - Stop all services while preserving data volumes"
	@echo "  make restart        - Restart all running services"
	@echo "  make status         - Inspect container status and healthcheck results"
	@echo "  make doctor         - Verify environment, .env, and Docker inside wafbench-cli"
	@echo "  make reset          - Trigger fixture reset: POST 127.0.0.1:8001/health/reset"
	@echo "  make mode-detection - Recreate waf-gateway with WAF_RULE_ENGINE=DetectionOnly"
	@echo "  make mode-blocking  - Recreate waf-gateway with WAF_RULE_ENGINE=On"
	@echo "  make profile-c0     - Recreate waf-gateway with WAF_PROFILE=c0_baseline"
	@echo "  make profile-c1     - Recreate waf-gateway with WAF_PROFILE=c1_tuned"
	@echo "  make reload-waf     - Recreate waf-gateway cleanly from .env configuration"
	@echo "  make logs           - Stream live logs from all containers"
	@echo "  make test           - Execute automated 3-state test harness in Docker"
	@echo "  make clean          - Remove all containers, volumes, and data volumes"
	@echo "======================================================================"

build-cli:
	@echo "[+] Building self-contained wafbench-cli Docker image..."
	HOST_PWD="$(CURDIR)" $(COMPOSE) --profile cli build wafbench-cli

tui:
	@$(CLI_RUN)

cli:
	@$(CLI_RUN) --menu

up:
	@echo "[+] Initializing .env and starting WAFBench laboratory (7 services + CLI image)..."
	@if [ ! -f .env ] && [ -f .env.example ]; then cp .env.example .env; fi
	HOST_PWD="$(CURDIR)" $(COMPOSE) --profile cli build wafbench-cli
	$(COMPOSE) up -d --build --wait --wait-timeout 120

down:
	@echo "[-] Stopping WAFBench laboratory..."
	$(COMPOSE) down

restart:
	@echo "[*] Restarting services..."
	$(COMPOSE) restart

status:
	@echo "[*] Service status and health checks:"
	$(COMPOSE) ps

reset:
	@echo "[*] Triggering application fixture reset (POST 127.0.0.1:8001/health/reset)..."
	@$(CLI_RUN) reset

doctor:
	@$(CLI_RUN) doctor

define set_env_key
	@if [ ! -f .env ] && [ -f .env.example ]; then cp .env.example .env; fi; \
	if [ -f .env ] && grep -q '^$(1)=' .env; then \
		sed -i 's|^$(1)=.*|$(1)=$(2)|' .env; \
	else \
		printf '%s=%s\n' '$(1)' '$(2)' >> .env; \
	fi
endef

mode-detection:
	@echo "[*] Activating WAF mode: DetectionOnly"
	$(call set_env_key,WAF_RULE_ENGINE,DetectionOnly)
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway
	@echo "[OK] DetectionOnly mode successfully activated."

mode-blocking:
	@echo "[*] Activating WAF mode: Blocking (On)"
	$(call set_env_key,WAF_RULE_ENGINE,On)
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway
	@echo "[OK] Blocking mode successfully activated."

profile-c0:
	@echo "[*] Activating WAF profile: c0_baseline"
	$(call set_env_key,WAF_PROFILE,c0_baseline)
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway
	@echo "[OK] C0 Baseline profile successfully activated."

profile-c1:
	@echo "[*] Activating WAF profile: c1_tuned"
	$(call set_env_key,WAF_PROFILE,c1_tuned)
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway
	@echo "[OK] C1 Tuned profile successfully activated."

reload-waf:
	@echo "[*] Recreating waf-gateway from declarative environment configuration..."
	$(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway

logs:
	$(COMPOSE) logs -f

test:
	@echo "[*] Executing test runner inside wafbench-cli..."
	HOST_PWD="$(CURDIR)" $(COMPOSE) --profile cli run --rm --entrypoint python3 wafbench-cli runner/test.py

clean:
	@echo "[!] Purging all containers, volumes, and networks..."
	$(COMPOSE) down -v --remove-orphans

up-juiceshop:
	@echo "[+] Starting OWASP Juice Shop local QA target (:8002 loopback)..."
	$(COMPOSE) -f docker-compose.yml -f docker/docker-compose.targets.yml --profile juiceshop up -d --wait --wait-timeout 120 juiceshop

up-wordpress:
	@echo "[+] Starting WordPress CMS local QA target (:8003 loopback)..."
	$(COMPOSE) -f docker-compose.yml -f docker/docker-compose.targets.yml --profile wordpress up -d --wait --wait-timeout 120 wp-db wordpress

switch-express:
	@echo "[*] Pointing wb-gateway upstream to Reference Express (vulnerable-app:3000)..."
	BACKEND_HOST=vulnerable-app BACKEND_PORT=3000 $(COMPOSE) up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway

switch-juiceshop:
	@echo "[*] Pointing wb-gateway upstream to OWASP Juice Shop (juiceshop:3000)..."
	BACKEND_HOST=juiceshop BACKEND_PORT=3000 $(COMPOSE) -f docker-compose.yml -f docker/docker-compose.targets.yml up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway

switch-wordpress:
	@echo "[*] Pointing wb-gateway upstream to WordPress CMS (wordpress:80)..."
	BACKEND_HOST=wordpress BACKEND_PORT=80 $(COMPOSE) -f docker-compose.yml -f docker/docker-compose.targets.yml up -d --wait --wait-timeout 90 --force-recreate --no-deps waf-gateway

gotestwaf-local:
	@echo "[*] Running local GoTestWAF v0.5.8 comparison against internal waf-gateway..."
	mkdir -p runner/results/gotestwaf
	$(COMPOSE) -f docker-compose.yml -f docker/docker-compose.targets.yml --profile gotestwaf run --rm gotestwaf
