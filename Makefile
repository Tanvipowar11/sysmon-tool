.PHONY: test lint check report cron-install cron-remove
test:
	python3 -m pytest -q
	bash tests/test_scripts.sh
lint:
	ruff check sysmon tests
	shellcheck scripts/*.sh tests/*.sh
check:
	python3 -m sysmon check
report:
	python3 -m sysmon report --logs --stdout
cron-install:
	scripts/install_cron.sh install
cron-remove:
	scripts/install_cron.sh uninstall
