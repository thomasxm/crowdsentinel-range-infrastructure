# crowdsentinel-range — runnable entry points. All `verify` targets are FREE (no AWS spend).

TF := terraform -chdir=terraform
TF_NETWORK_DOMAIN := terraform -chdir=terraform/posture-network-domain
# checkov at the version pr.yml pins, independent of any local install
CHECKOV := uvx --python 3.12 --from checkov==3.2.524 checkov

.PHONY: help verify ci-local range-map fmt fmt-check tf-init tf-validate tf-test py-test test-unit test-cov test-policy test-integration test-e2e test-all secrets secrets-baseline lint-tf iac-scan compose-scan detect-ip state-backend up connect mcp seed ingest-evtx ingest-datasets uat attack provision-windows attack-windows attack-cleanup espw destroy all clean test coverage coverage-evtx sigma-rules posture-up posture-provision posture-pin posture-connect posture-disconnect posture-plant posture-status posture-down posture-linux-up posture-linux-plant posture-linux-status posture-linux-pin posture-linux-down mcp-watch gen-ir-demo ir-demo-data plant-obfuscated ir-demo-check

all: verify ## Default target — run the full local verification pipeline (no AWS)

clean: ## Remove local generated artefacts (.terraform cache, pycache)
	rm -rf terraform/.terraform __pycache__ tests/__pycache__ scripts/__pycache__ range_tools/__pycache__ .pytest_cache

test: py-test ## Run unit tests (convention alias for py-test)

help: ## Show targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-16s %s\n", $$1, $$2}'

verify: fmt-check tf-validate tf-test lint-tf iac-scan py-test secrets ## Free pipeline: tiers 1-3 (no AWS)

fmt: ## Format Terraform
	$(TF) fmt -recursive

fmt-check: ## Check Terraform formatting
	$(TF) fmt -check -recursive

tf-init: ## terraform init (no backend): the range and the posture network domain roots
	$(TF) init -backend=false -input=false
	$(TF_NETWORK_DOMAIN) init -backend=false -input=false

tf-validate: tf-init ## terraform validate (both roots)
	$(TF) validate
	$(TF_NETWORK_DOMAIN) validate

tf-test: tf-init ## Tier-2 plan-time contract tests (mocked provider, both roots)
	$(TF) test
	$(TF_NETWORK_DOMAIN) test

py-test: ## Tier-3 Python unit tests
	uv run --group dev pytest

# --- Testing pyramid (docs/plans/2026-07-18-testing-suite-design.md) ---
test-unit: ## Tier-1 unit tests (fast, offline, pure logic)
	uv run --group dev pytest tests/unit
test-cov: ## Unit tests with coverage + policy floor (ratchets toward 80%)
	uv run --group dev pytest tests/unit --cov=range_tools --cov=scripts --cov-report=term-missing --cov-fail-under=45
test-policy: ## Policy-as-code: every public function has a test
	uv run --group dev python scripts/check_test_per_function.py
test-integration: ## Tier-2 integration: Testcontainers ES (Docker, no AWS) + terraform contract
	uv run --group dev --group testint pytest tests/integration -m integration
	$(MAKE) tf-test
test-e2e: ## Tier-3 E2E against a LIVE range (skips cleanly when range env absent)
	uv run --group dev --group integration pytest tests/integration -m e2e
test-all: test-policy test-cov test-integration ## Full offline suite (add test-e2e when a range is up)
	@echo "test-all complete (unit+coverage+policy+integration). Run 'make test-e2e' against a live range."

secrets: ## Secret detection (detect-secrets vs .secrets.baseline)
	uvx --from detect-secrets==1.5.0 detect-secrets-hook --baseline .secrets.baseline $$(git ls-files)

secrets-baseline: ## Regenerate .secrets.baseline (run after auditing new findings)
	uvx detect-secrets@1.5.0 scan \
	  --exclude-files '\.venv/.*' --exclude-files '\.terraform/.*' \
	  --exclude-files '.*\.tfstate.*' --exclude-files 'uv\.lock' --exclude-files '.*\.pyc' \
	  --exclude-files '\.secrets\.baseline' \
	  > .secrets.baseline

lint-tf: ## tflint (terraform ruleset)
	tflint --chdir=terraform --recursive

iac-scan: ## IaC security scan: trivy HIGH/CRITICAL gate + checkov hard-fail
	trivy config --severity HIGH,CRITICAL --exit-code 1 --skip-dirs '.terraform,.venv' --ignorefile .trivyignore.yaml terraform
	$(CHECKOV) -d terraform --quiet --compact

ci-local: fmt-check tf-validate tf-test iac-scan test-cov test-policy ## The pr.yml jobs skipped while CI_LONG_JOBS=off
	uv run --group dev --group testint pytest tests/integration -m integration
	uvx prek run psscriptanalyzer --all-files --stage manual

compose-scan: ## Advisory docker-compose scan via KICS (NON-blocking; trivy/checkov can't scan compose)
	-docker run --rm -v "$$PWD:/path" \
	  checkmarx/kics@sha256:8b191adbd156038cfbc163fd1ab1b210c839bd9e065777287eadc8d267a60b9d \
	  scan -p /path/provisioning/linux/elasticsearch --type DockerCompose \
	  --exclude-queries a88baa34-e2ad-44ea-ad6f-8cac87bc7c71 --no-progress -o /tmp/kics-out --report-formats json

detect-ip: ## Print operator public IP /32 — FAILS CLOSED if detection fails
	@ip=$$(curl -sf https://checkip.amazonaws.com) ; \
	 if [ -z "$$ip" ] ; then echo "FAIL CLOSED: operator IP detection failed; refusing to continue" >&2 ; exit 1 ; fi ; \
	 echo "$$ip/32"

state-backend: ## Bootstrap the persistent S3 remote-state bucket (run ONCE per account, before first 'up')
	./bootstrap/state-backend/create-state-bucket.sh

up: ## Spin up the full range (Linux SIEM + Windows victim). HIDE_IP=1 masks your public IP in the output; [RANGE_VPC_CIDR=10.50.0.0/16] [POSTURE_VPC_CIDR=10.60.0.0/16]
	./scripts/range.sh up $(if $(HIDE_IP),--hide-ip)

connect: ## Open the SSM tunnel: localhost:19200 (RANGE_LPORT) -> range Elasticsearch
	./scripts/range.sh connect

mcp: ## Start the CrowdSentinel MCP server pointed at the range ES (needs 'make connect' up)
	./scripts/range.sh mcp

mcp-watch: ## Every CrowdSentinel MCP tool call, live: run in a terminal next to Claude while range-mcp.sh serves
	@./scripts/range-mcp.sh watch

seed: ## Plant a CEF dataset into ES via the tunnel (make seed FILE=/path/to/ssh.cef)
	./scripts/range.sh seed $(FILE)

ingest-evtx: ## Ingest sbousseaden EVTX attack samples -> evtx-attack-samples index (needs tunnel up)
	./scripts/range.sh ingest-evtx $(EVTX_DIR)

ingest-datasets: ## Ingest OTRF Security-Datasets (Mordor) -> securitydatasets-* indices (needs tunnel up). Timeline spread ON by default (REBASE_WINDOW=60, anchored to the attack; REBASE_WINDOW=0 opts out)
	./scripts/range.sh ingest-datasets

sigma-rules: ## Fetch the pinned SigmaHQ ruleset into .sigma/ (idempotent; used by 'make coverage')
	./scripts/fetch_sigma_rules.sh

coverage: ## Detection-coverage scorecard: SigmaHQ -> range ES -> coverage%% + ATT&CK Navigator layer (free, no AWS)
	./scripts/coverage.sh

coverage-evtx: ## Offline EVTX coverage via hayabusa (samples in .cache/, fetched if missing; EVTX_DIR overrides)
	./scripts/coverage_evtx.sh

uat: ## Run user acceptance tests (tunnel + seed + hunt) against the live range
	./tests/uat/uat.sh

gen-killchain: ## Regenerate the default chain, or APT=<slug> a profile file (fetches pinned ART; run + commit after editing CHAIN/REWRITE or a profile)
ifeq ($(APT),)
	@echo "regenerating killchain.generated.sh from generate-killchain.py (pinned ART SHA)..."
	uv run --with pyyaml python provisioning/linux/attack/generate-killchain.py \
	  > provisioning/linux/attack/killchain.generated.sh.tmp
	mv provisioning/linux/attack/killchain.generated.sh.tmp provisioning/linux/attack/killchain.generated.sh
	@echo "done — review the diff and commit (it is shipped to the box via S3 on 'make up')"
else
	@echo "regenerating killchain.$(APT).generated.sh from profile scenarios/apt/$(APT)*.yml ..."
	uv run --with pyyaml python provisioning/linux/attack/generate-killchain.py \
	  --profile $(wildcard scenarios/apt/$(APT)*.yml) \
	  --out provisioning/linux/attack/killchain.$(APT).generated.sh
	@echo "done — review the diff and commit the profile kill-chain"
endif

attack: ## Run the Linux kill-chain; APT=<slug> fires ONE profile (empty=full). DWELL=1 spreads it across the profile's tempo. Auto-scrubs after (KEEP_RIG=1 to skip; MODE=cleanup reverts)
	APT=$(APT) DWELL=$(DWELL) ./scripts/range.sh attack $(MODE)

provision-windows: ## (Re-)provision the Windows victim host: Sysmon + Winlogbeat modules
	./scripts/range.sh provision-windows

attack-windows: ## Run ART + PurpleSharp on Windows (refuses while Microsoft Defender is on); APT=<slug> fires ONE adversary's Windows leg (empty = full chain). Auto-scrubs after (KEEP_RIG=1 to skip)
	APT=$(APT) ./scripts/range.sh attack-windows

gen-ir-demo: ## Regenerate the CS IR demo plants (scenarios/ir-demo) from generate_plants.py; commit the result
	uv run python scenarios/ir-demo/generate_plants.py

ir-demo-data: ## CS IR demo: every plant and log on both boxes: Linux kill chain, Windows chain + EVTX, OTRF datasets, CEF (SEED_DATA=/path/ssh.cef), obfuscated commands
	SEED_DATA=$(SEED_DATA) ./scripts/range.sh ir-demo-data

plant-obfuscated: ## CS IR demo: run commands that hide C2 URLs behind encoding/encryption on the Linux and Windows boxes (ground truth -> .runs/plant-obfuscated.json)
	./scripts/range.sh plant-obfuscated

ir-demo-check: ## CS IR demo: ask the 3 demo prompts through a separate headless Claude on the range MCP server; check the planted techniques and C2 addresses are named (needs range-mcp.sh running)
	./scripts/ir_demo_check.sh

attack-cleanup: ## Standalone rig cleanup (also auto-run by attack/attack-windows). Default dry-run; MODE=apply to delete
	./scripts/range.sh attack-cleanup $(MODE)

espw: ## Print the range ES password (from SSM)
	@./scripts/range.sh espw

vr-config: ## Fetch the Velociraptor MCP api_client.yaml from SSM -> ./.vr/api_client.yaml
	./scripts/range.sh vr-config

vr-connect: ## Open the SSM tunnel: localhost:8001 -> range Velociraptor API
	./scripts/range.sh vr-connect

destroy: ## Tear down the range and, if deployed, the posture network domain (auto-runs the cost guard after)
	./scripts/range.sh destroy

# ── Posture network domain: Windows and Linux targets for CrowdSentinel posture (docs/plans/2026-11-14-posture-network-domain-design.md)
posture-up: ## Deploy + provision + pin the posture network domain (POSTURE_SCAN_PUBKEY=<key.pub> [POSTURE_PATCH_PUBKEY=<key.pub>] [POSTURE_TARGETS=win2022,dc2022,ubuntu2404,...] [POSTURE_LINUX=local|aws|keep, default local: ubuntu2404 is a free container here; keep: leave a running local box exactly as it is] [POSTURE_VPC_CIDR=10.60.0.0/16] [RANGE_VPC_CIDR=10.50.0.0/16]; backstop after POSTURE_BACKSTOP_HOURS, default 8)
	./scripts/range.sh posture-up

posture-provision: ## Re-run the Windows/Linux bootstrap on every network domain target over SSM
	./scripts/range.sh posture-provision

posture-pin: ## Fetch WinRM certificates, sshd host keys (and known_hosts) and scan password over SSM into .posture-network-domain/
	./scripts/range.sh posture-pin

posture-connect: ## SSM port forwards on 127.0.0.1: 15986/2322 (win2025 PSRP/SSH), 25986 (win2022), 35986 (dc2022), 2324/2325 (ubuntu2404/2204)
	./scripts/range.sh posture-connect

posture-disconnect: ## Stop the posture network domain port forwards
	./scripts/range.sh posture-disconnect

posture-plant: ## Lab fixtures (what posture should find and fix) on every posture target that is up, the local Linux box included; Windows targets get Microsoft Defender off first
	./scripts/range.sh posture-plant

posture-status: ## What the posture network domain has deployed, its tunnels, backstop timer and the local Linux box
	./scripts/range.sh posture-status

posture-down: ## Destroy the posture network domain and verify nothing is left billing; remove the local Linux box
	./scripts/range.sh posture-down

# ── The local Linux posture box alone (Docker, no AWS account): POSTURE_SCAN_PUBKEY=<key.pub> [POSTURE_PATCH_PUBKEY=<key.pub>]
posture-linux-up: ## A fresh local Ubuntu 24.04 posture box on 127.0.0.1:2324 (Docker; no AWS)
	./scripts/posture_local_linux.sh up

posture-linux-plant: ## Lab fixtures on the local Linux box
	./scripts/posture_local_linux.sh plant

posture-linux-status: ## Is the local Linux box up
	./scripts/posture_local_linux.sh status

posture-linux-pin: ## Pin the running local Linux box again (host key, known_hosts); changes nothing on it
	./scripts/posture_local_linux.sh pin

posture-linux-down: ## Remove the local Linux box
	./scripts/posture_local_linux.sh down

range-map: ## Range map dashboard on http://127.0.0.1:8765 (boxes, plants, remediation; read-only; RANGEMAP_ARGS=--no-aws)
	uv run python scripts/range_dashboard.py $(RANGEMAP_ARGS)

cost-check: ## Cost guard: verify the range leaves ZERO billable resources (run any time)
	./scripts/cost-check.sh
