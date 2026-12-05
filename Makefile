IMAGE_NAME := yubi-voice-safety

ifeq ($(OS),Windows_NT)
MKDIR_RUN = if not exist "outputs\run" mkdir "outputs\run"
MKDIR_BENCH = if not exist "outputs\bench" mkdir "outputs\bench"
else
MKDIR_RUN = mkdir -p outputs/run
MKDIR_BENCH = mkdir -p outputs/bench
endif

.PHONY: build run test bench test-local bench-local

build:
	docker build -t $(IMAGE_NAME) .

run: build
	$(MKDIR_RUN)
	docker run --rm -v "$(CURDIR)/outputs:/app/outputs" $(IMAGE_NAME) python -m src.cli run

test: build
	docker run --rm $(IMAGE_NAME) python -m pytest -v

bench: build
	$(MKDIR_BENCH)
	docker run --rm -v "$(CURDIR)/outputs:/app/outputs" $(IMAGE_NAME) python -m src.cli bench

test-local:
	python -m pytest -v

bench-local:
	python -m src.cli bench
