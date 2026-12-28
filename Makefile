.PHONY: help up down ps logs migrate seed test test-unit test-integration test-security web-build lint clean

help:
	@echo "SentinelX Operations Makefile"
	@echo "  make up               Build and start full Docker Compose stack"
	@echo "  make down             Stop and remove containers"
	@echo "  make ps               Show container status"
	@echo "  make logs             Tail service logs"
	@echo "  make migrate          Run Alembic database migrations"
	@echo "  make seed             Populate clearly labeled synthetic demo data"
	@echo "  make train-ml         Run synthetic dataset generation + ML training pipeline"
	@echo "  make test             Run unit, integration, and security pytest suites"
	@echo "  make web-build        Typecheck and build Next.js frontend"

up:
	docker compose up --build -d

down:
	docker compose down

ps:
	docker compose ps

logs:
	docker compose logs -f

migrate:
	alembic -c migrations/alembic.ini upgrade head

seed:
	python3 infrastructure/scripts/seed_db.py

train-ml:
	python3 -m ml.training.run_pipeline

test-unit:
	pytest tests/unit -v

test-integration:
	pytest tests/integration -v

test-security:
	pytest tests/security -v

test:
	pytest tests/unit tests/integration tests/security -v

web-build:
	cd apps/web && npm run lint && npm run typecheck && npm run build

lint:
	ruff check apps/api services ml tests infrastructure
