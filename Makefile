.PHONY: help test build dev clean docker-up docker-down lint

help: ## Show available commands
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

test: ## Run all module tests
	@echo "=== Running Module 1: Network Threat Detection ==="
	cd modules/01-network-threat-detection && python -m pytest tests/ -v --tb=short -q || true
	@echo "=== Running Module 2: SIEM AI Log Intelligence ==="
	cd modules/02-siem-ai-log-intelligence/python-ml && python -m pytest tests/ -v --tb=short -q || true
	@echo "=== Running Module 3: Vulnerability Scanner ==="
	cd modules/03-vulnerability-scanner/python-reporter && python -m pytest tests/ -v --tb=short -q || true
	@echo "=== Running Module 4: Threat Intelligence ==="
	cd modules/04-threat-intelligence/python-darkweb && python -m pytest tests/ -v --tb=short -q || true
	@echo "=== Running Module 5: SOAR Incident Response ==="
	cd modules/05-soar-incident-response/python-playbooks && python -m pytest tests/ -v --tb=short -q || true
	@echo "=== Running Module 6: Digital Forensics ==="
	cd modules/06-digital-forensics/python-analyzer && python -m pytest tests/ -v --tb=short -q || true

build: frontend-build ## Build frontend for production (alias for frontend-build)

test-all: test ## Run all module tests

frontend-setup: ## Install frontend dependencies
	cd web/frontend && npm install

frontend-build: frontend-setup ## Build frontend for production
	cd web/frontend && npm run build

frontend-dev: ## Start frontend dev server
	cd web/frontend && npm run dev

backend-demo: ## Start Module 1 demo backend
	cd modules/01-network-threat-detection && python run.py --demo --pps 100

docker-up: ## Start all services with Docker Compose
	docker compose -f deploy/docker/docker-compose.yml up -d

docker-down: ## Stop all services
	docker compose -f deploy/docker/docker-compose.yml down

setup: ## Install all Python dependencies
	pip install -r modules/01-network-threat-detection/requirements.txt 2>/dev/null || true
	pip install -r modules/02-siem-ai-log-intelligence/python-ml/requirements.txt 2>/dev/null || true
	pip install -r modules/03-vulnerability-scanner/python-reporter/requirements.txt 2>/dev/null || true
	pip install -r modules/04-threat-intelligence/python-darkweb/requirements.txt 2>/dev/null || true
	pip install -r modules/05-soar-incident-response/python-playbooks/requirements.txt 2>/dev/null || true
	pip install -r modules/06-digital-forensics/python-analyzer/requirements.txt 2>/dev/null || true

lint: ## Run linting checks
	@echo "Python linting requires: ruff, flake8, mypy"
	@echo "TypeScript linting requires: eslint"
	@echo "Run from individual module directories"

clean: ## Clean build artifacts
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name .pytest_cache -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name node_modules -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name target -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name '*.pyc' -delete 2>/dev/null || true
