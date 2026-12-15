.PHONY: test tf-validate smoke
test:
	python -m pytest -q
tf-validate:
	cd terraform && terraform fmt -check && terraform init -backend=false && terraform validate
smoke:
	bash scripts/smoke.sh
