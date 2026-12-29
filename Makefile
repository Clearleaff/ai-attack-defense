.PHONY: help test validate security demo demo-down report

help:
	@echo "Clearleaff/ai-attack-defense targets:"
	@echo "  make test       Run log analyzer, FastAPI (venv), and Spring Boot security tests"
	@echo "  make validate   Validate Nginx configs, Docker Compose, Kubernetes YAML, Terraform, ShellCheck, Actionlint"
	@echo "  make security   Run Gitleaks secret scan and Trivy IaC misconfiguration scan"
	@echo "  make demo       Boot local FastAPI + Prometheus + Grafana stack and run verification scenarios"
	@echo "  make demo-down  Stop and clean up local demo containers"
	@echo "  make report     Run local log analyzer against synthetic fixture logs"

test:
	pytest -v tools/log-analyzer/tests/test_analyzer.py
	cd templates/spring-boot && mvn test -B
	@if [ ! -d .venv ]; then python3 -m venv .venv && .venv/bin/pip install -q -r templates/fastapi/requirements.txt; fi
	cd templates/fastapi && ../../.venv/bin/python -m pytest -v tests/test_security.py

validate:
	docker run --rm --entrypoint nginx -v "$$PWD/templates/nginx:/etc/nginx:ro" nginx:1.27-alpine -t
	mkdir -p templates/docker/secrets && printf 'tmp-jwt-key' > templates/docker/secrets/jwt_signing_secret.txt && printf 'tmp-db-pw' > templates/docker/secrets/db_password.txt
	docker compose -f templates/docker/compose.secure.yml config -q
	rm -rf templates/docker/secrets
	cd templates/cloud/terraform/gcp-workload-perimeter && terraform fmt -check -recursive . && terraform init -backend=false -input=false >/dev/null && terraform validate && tflint --recursive && terraform test
	shellcheck examples/secure-web-app/run_demo.sh
	actionlint .github/workflows/*.yml

security:
	gitleaks detect --source . --no-git --verbose
	trivy config . --severity HIGH,CRITICAL --exit-code 1 --skip-dirs '**/.terraform'

demo:
	chmod +x examples/secure-web-app/run_demo.sh
	docker compose -f examples/secure-web-app/compose.demo.yml up -d --build
	bash examples/secure-web-app/run_demo.sh

demo-down:
	docker compose -f examples/secure-web-app/compose.demo.yml down -v --remove-orphans

report:
	mkdir -p examples/secure-web-app/demo_output
	python3 tools/log-analyzer/analyze_logs.py --input tests/fixtures/sample-access.log --anonymize-ips --auth-fail-threshold 3 --format html --out examples/secure-web-app/demo_output/security-report.html
	python3 tools/log-analyzer/analyze_logs.py --input tests/fixtures/sample-access.log --anonymize-ips --auth-fail-threshold 3 --format text
