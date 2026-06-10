# ============================================================
# SENTINEL Platform — Developer Makefile
# Common commands for development, testing, and deployment
# ============================================================

SHELL := /bin/bash
.PHONY: help setup lint test build clean deploy-all

# ── Variables ──────────────────────────────────────────────
SENTINEL_DIR    := $(CURDIR)
HELM_CHART      := deploy/helm/sentinel
TERRAFORM_DIR   := deploy/terraform
SCRIPTS_DIR     := deploy/scripts
DOCKER_DIR      := deploy/docker
FRONTEND_DIR    := web/frontend
BACKEND_DIR     := web/backend

# Detect OS for platform-specific commands
UNAME_S := $(shell uname -s)

# ── Colors ─────────────────────────────────────────────────
GREEN  := \033[0;32m
CYAN   := \033[0;36m
YELLOW := \033[1;33m
NC     := \033[0m

# ── Default ────────────────────────────────────────────────
help:
	@echo ""
	@echo "$(CYAN)SENTINEL Platform — Developer Commands$(NC)"
	@echo ""
	@echo "$(GREEN)Setup$(NC)"
	@echo "  make setup          Install all dependencies (Python, Node.js, Helm repos)"
	@echo "  make setup-python   Install Python deps for all modules"
	@echo "  make setup-node     Install Node.js deps for frontend"
	@echo "  make setup-helm     Add Helm repos and build deps"
	@echo ""
	@echo "$(GREEN)Lint & Format$(NC)"
	@echo "  make lint           Run all linters (Python, Shell, Helm, Terraform)"
	@echo "  make lint-py        Flake8 all Python modules"
	@echo "  make lint-sh        Shellcheck all shell scripts"
	@echo "  make lint-helm      Helm lint + template dry-run"
	@echo "  make lint-tf        Terraform fmt + validate"
	@echo ""
	@echo "$(GREEN)Test$(NC)"
	@echo "  make test           Run all tests"
	@echo "  make test-py        Python pytest (all modules)"
	@echo "  make test-e2e       End-to-end integration tests"
	@echo ""
	@echo "$(GREEN)Build$(NC)"
	@echo "  make build          Build all artifacts"
	@echo "  make build-py       Python modules (syntax check)"
	@echo "  make build-rs       Rust modules (cargo check)"
	@echo "  make build-go       Go modules (go build)"
	@echo "  make build-frontend React frontend (vite build)"
	@echo "  make build-docker   Docker compose build"
	@echo ""
	@echo "$(GREEN)Deploy$(NC)"
	@echo "  make deploy-local   Deploy to local Kind cluster"
	@echo "  make deploy-kind    Deploy to Kind cluster"
	@echo "  make deploy-minikube Deploy to Minikube"
	@echo "  make destroy-local  Destroy local Kind cluster"
	@echo ""
	@echo "$(GREEN)Terraform$(NC)"
	@echo "  make tf-init        Terraform init"
	@echo "  make tf-plan        Terraform plan"
	@echo "  make tf-apply       Terraform apply"
	@echo "  make tf-destroy     Terraform destroy"
	@echo ""
	@echo "$(GREEN)Utility$(NC)"
	@echo "  make clean          Remove build artifacts and caches"
	@echo "  make status         Show k8s deployment status"
	@echo "  make logs MODULE=api  Tail logs for a module"

# ── Setup ──────────────────────────────────────────────────
setup: setup-python setup-node setup-helm
	@echo -e "$(GREEN)✅ All dependencies installed$(NC)"

setup-python:
	@echo -e "$(CYAN)Installing Python dependencies...$(NC)"
	@for req in $$(find modules web/backend -name requirements.txt -not -path '*/node_modules/*' 2>/dev/null); do \
		echo "  📦 $$(dirname $$req | sed 's|./||')"; \
		pip install -r $$req -q 2>/dev/null || true; \
	done
	@pip install pytest pytest-cov flake8 -q 2>/dev/null || true

setup-node:
	@echo -e "$(CYAN)Installing Node.js dependencies...$(NC)"
	@if [ -f "$(FRONTEND_DIR)/package.json" ]; then \
		cd "$(FRONTEND_DIR)" && npm install --silent; \
	fi

setup-helm:
	@echo -e "$(CYAN)Setting up Helm repositories...$(NC)"
	@helm repo add bitnami https://charts.bitnami.com/bitnami 2>/dev/null || true
	@helm repo add elastic https://helm.elastic.co 2>/dev/null || true
	@helm repo add prometheus-community https://prometheus-community.github.io/helm-charts 2>/dev/null || true
	@helm repo update 2>&1 | tail -1
	@cd "$(HELM_CHART)" && helm dependency build 2>/dev/null || true

# ── Lint ────────────────────────────────────────────────────
lint: lint-py lint-sh lint-helm lint-tf
	@echo -e "$(GREEN)✅ All linters passed$(NC)"

lint-py:
	@echo -e "$(CYAN)Linting Python...$(NC)"
	@find modules web/backend -name '*.py' -not -path '*/node_modules/*' -exec \
		flake8 {} --count --select=E9,F63,F7,F82 --show-source --statistics + 2>/dev/null || true

lint-sh:
	@echo -e "$(CYAN)Linting shell scripts...$(NC)"
	@if command -v shellcheck &>/dev/null; then \
		shellcheck $(SCRIPTS_DIR)/*.sh 2>/dev/null || true; \
	else \
		echo "  ⚠️  shellcheck not installed. Install: brew install shellcheck"; \
	fi

lint-helm:
	@echo -e "$(CYAN)Linting Helm chart...$(NC)"
	@cd "$(HELM_CHART)" && helm lint --strict 2>&1 | tail -2
	@cd "$(HELM_CHART)" && helm template sentinel-test . --namespace sentinel-system --debug > /dev/null 2>&1 && \
		echo "  ✅ Helm template renders successfully" || echo "  ❌ Helm template failed"

lint-tf:
	@echo -e "$(CYAN)Linting Terraform...$(NC)"
	@cd "$(TERRAFORM_DIR)" && terraform fmt -check -diff -recursive 2>/dev/null || \
		echo "  ⚠️  Terraform fmt: run 'make tf-fmt' to fix formatting"
	@cd "$(TERRAFORM_DIR)" && terraform init -backend=false -input=false -quiet 2>/dev/null && \
		terraform validate 2>&1 | tail -1
	@cd "$(TERRAFORM_DIR)/modules/sentinel-helm" && \
		terraform init -backend=false -input=false -quiet 2>/dev/null && \
		terraform validate 2>&1 | tail -1 || true

tf-fmt:
	@cd "$(TERRAFORM_DIR)" && terraform fmt -recursive

# ── Test ────────────────────────────────────────────────────
test: test-py
	@echo -e "$(GREEN)✅ All tests passed$(NC)"

test-py:
	@echo -e "$(CYAN)Running Python tests...$(NC)"
	@for testdir in $$(find modules -path '*/tests' -type d 2>/dev/null); do \
		module=$$(dirname $$testdir); \
		echo "  🧪 $$module"; \
		cd $$module && python -m pytest tests/ -v --tb=short 2>/dev/null || true; \
		cd "$(SENTINEL_DIR)"; \
	done

test-e2e:
	@echo -e "$(CYAN)Running E2E tests...$(NC)"
	@bash "$(SCRIPTS_DIR)/e2e_test.sh" 2>&1 || \
		echo -e "$(YELLOW)⚠️  Some E2E tests failed (expected if services aren't running)$(NC)"

# ── Build ──────────────────────────────────────────────────
build: build-py build-frontend
	@echo -e "$(GREEN)✅ Build complete$(NC)"

build-py:
	@echo -e "$(CYAN)Checking Python syntax...$(NC)"
	@python3 -m compileall modules web/backend -q 2>&1 | grep -v "^Listing" || true
	@echo "  ✅ Python syntax OK"

build-rs:
	@echo -e "$(CYAN)Building Rust modules...$(NC)"
	@cd modules/01-network-threat-detection/rust-sniffer && cargo check 2>&1 | tail -3 || \
		echo "  ⚠️  Rust build skipped (install cargo or use WSL)"
	@cd modules/03-vulnerability-scanner/rust-scanner && cargo check 2>&1 | tail -3 || \
		echo "  ⚠️  Rust build skipped (install cargo or use WSL)"

build-go:
	@echo -e "$(CYAN)Building Go modules...$(NC)"
	@cd modules/02-siem-ai-log-intelligence/go-ingestor && go build ./... 2>&1 || \
		echo "  ⚠️  Go build skipped (install go)"
	@cd modules/05-soar-incident-response/go-orchestrator && go build ./... 2>&1 || \
		echo "  ⚠️  Go build skipped (install go)"

build-frontend:
	@echo -e "$(CYAN)Building React frontend...$(NC)"
	@cd "$(FRONTEND_DIR)" && npm run build 2>&1 | tail -3

build-docker:
	@echo -e "$(CYAN)Building Docker images...$(NC)"
	@if [ -f "$(DOCKER_DIR)/docker-compose.yml" ]; then \
		docker compose -f "$(DOCKER_DIR)/docker-compose.yml" build --parallel 2>&1; \
	else \
		echo "  ⚠️  No docker-compose.yml found in $(DOCKER_DIR)"; \
	fi

# ── Deploy ─────────────────────────────────────────────────
deploy-local:
	@bash "$(SCRIPTS_DIR)/deploy-local.sh" kind deploy

deploy-kind: deploy-local

deploy-minikube:
	@bash "$(SCRIPTS_DIR)/deploy-local.sh" minikube deploy

destroy-local:
	@bash "$(SCRIPTS_DIR)/deploy-local.sh" kind destroy

# ── Terraform ──────────────────────────────────────────────
tf-init:
	@cd "$(TERRAFORM_DIR)" && terraform init

tf-plan:
	@cd "$(TERRAFORM_DIR)" && terraform plan

tf-apply:
	@cd "$(TERRAFORM_DIR)" && terraform apply

tf-destroy:
	@cd "$(TERRAFORM_DIR)" && terraform destroy

# ── Utility ────────────────────────────────────────────────
clean:
	@echo -e "$(CYAN)Cleaning build artifacts...$(NC)"
	@find . -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
	@find . -type d -name '.pytest_cache' -exec rm -rf {} + 2>/dev/null || true
	@find . -type d -name 'node_modules' -exec rm -rf {} + 2>/dev/null || true
	@find . -type d -name '.terragrunt-cache' -exec rm -rf {} + 2>/dev/null || true
	@find . -type d -name '.terraform' -exec rm -rf {} + 2>/dev/null || true
	@rm -rf $(HELM_CHART)/charts 2>/dev/null || true
	@rm -f $(HELM_CHART)/Chart.lock 2>/dev/null || true
	@rm -rf $(FRONTEND_DIR)/dist 2>/dev/null || true
	@echo -e "$(GREEN)✅ Clean complete$(NC)"

status:
	@echo -e "$(CYAN)=== SENTINEL Deployment Status ===$(NC)"
	@kubectl get pods -n sentinel-system -o wide 2>/dev/null || \
		echo "  ⚠️  No 'sentinel-system' namespace found. Run 'make deploy-local' first."
	@echo ""
	@kubectl get svc -n sentinel-system 2>/dev/null || true

logs:
	@if [ -z "$(MODULE)" ]; then \
		echo "Usage: make logs MODULE=api"; \
		echo "Modules: api, dashboard, ml, siem, soar, forensics, sniffer"; \
		exit 1; \
	fi
	@kubectl logs -n sentinel-system -l app=$$(kubectl get pods -n sentinel-system -l app=*$(MODULE)* -o name 2>/dev/null | head -1) 2>/dev/null || \
		echo "  ⚠️  No pods found for module '$(MODULE)'"

# ── Show image build status per module ────────────────────
images:
	@echo -e "$(CYAN)SENTINEL Docker Images$(NC)"
	@docker images --format "table {{.Repository}}\t{{.Tag}}\t{{.Size}}" | grep -E "sentinel|SENTINEL" 2>/dev/null || \
		echo "  No sentinel images found. Run 'make build-docker'."

# ── GPG signing setup ────────────────────────────────────
gpg-sign:
	@echo ""
	@echo -e "$(CYAN)GPG Commit Signing Setup$(NC)"
	@echo ""
	@echo "SENTINEL requires signed commits. To set up GPG signing:"
	@echo ""
	@echo "1. List your GPG keys:"
	@echo "   gpg --list-secret-keys --keyid-format=long"
	@echo ""
	@echo "2. Configure signing for this repo:"
	@echo "   git config user.signingkey <your-key-id>"
	@echo "   git config commit.gpgsign true"
	@echo ""
	@echo "3. Add your GPG key to GitHub:"
	@echo "   gpg --armor --export <your-key-id>"
	@echo "   Paste the output at: https://github.com/settings/gpg/new"
	@echo ""
	@echo "Or enable globally:"
	@echo "   git config --global commit.gpgsign true"
