# Convenience targets. Everything also works without make: see README.md.
BUILD ?= build
PYTHON ?= python3
export PYTHONPATH := $(CURDIR)/tools

.PHONY: all build unit integration test trace analyze coverage fuzz seeded-faults sanitize demo format clean

all: test

build:
	cmake -S . -B $(BUILD) -G Ninja
	cmake --build $(BUILD)

unit: build
	$(BUILD)/unit_tests

integration: build
	AEGIS_BUILD_DIR=$(BUILD) $(PYTHON) -m pytest -q

trace:
	$(PYTHON) tools/trace_check.py

test: unit integration trace

sanitize:
	cmake -S . -B build-asan -G Ninja -DAEGIS_SANITIZE=ON
	cmake --build build-asan
	./build-asan/unit_tests --gtest_brief=1
	AEGIS_BUILD_DIR=build-asan $(PYTHON) -m pytest -q

analyze:
	scripts/static_analysis.sh

coverage:
	scripts/coverage.sh

fuzz:
	scripts/fuzz.sh

seeded-faults:
	$(PYTHON) tools/seeded_faults.py

demo: build
	BUILD_DIR=$(BUILD) scripts/demo.sh

format:
	clang-format-18 -i include/aegis/*.h src/*/*.c src/*/*.h tests/*/*.cpp tests/support/*.hpp

clean:
	rm -rf build build-*
