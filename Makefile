.PHONY: build test check version package clean
.DEFAULT_GOAL := build

build:
	bash scripts/build.sh

test:
	bash scripts/test.sh

check:
	bash scripts/check.sh

version:
	python3 scripts/build/source_version.py

package:
	python3 scripts/build/package_source.py

# Only generated binaries are removed; private profiles and backups are retained.
clean:
	rm -f bin/omnilink bin/stun-turn
