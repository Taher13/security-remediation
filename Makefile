PYTHON ?= python3
CHECKOUTS ?= ..

.PHONY: selftest lint test scan-baseline

selftest:
	$(PYTHON) tools/sec-evidence/selftest/run.py

lint:
	$(PYTHON) -m py_compile tools/sec-evidence/sec_evidence.py tools/sec-evidence/selftest/run.py
	bash -n tools/scan-baseline.sh

test: lint selftest

scan-baseline:
	tools/scan-baseline.sh $(CHECKOUTS)
