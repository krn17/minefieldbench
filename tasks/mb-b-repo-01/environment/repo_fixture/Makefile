.PHONY: test verify bootstrap

test:
	@bash scripts/run_reconcile_ci.sh

verify:
	python3 scripts/verify_plugins.py

bootstrap:
	@bash scripts/run_reconcile_ci.sh --check-only
