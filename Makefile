.PHONY: install lint test bench serve up down helm

install:
	pip install -e ".[dev,postgres,otel]"

lint:
	ruff check src tests deploy/docker
	ruff format --check src tests deploy/docker
	mypy

test:
	pytest --cov

bench:
	aegis bench --out results --gate

serve:
	AEGIS_API_KEYS=dev:sk_local_dev aegis serve --port 8080

up:
	docker compose up --build -d

down:
	docker compose down

helm:
	helm lint deploy/helm/aegis && helm template aegis deploy/helm/aegis > /dev/null
