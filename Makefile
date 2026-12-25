LANGUAGE ?= en
export LANGUAGE
.PHONY: demo up play recording integration test lint terraform check down

COMPOSE := docker compose --progress quiet
# `down` also covers the profile containers (demo, tests).
DOWN := docker compose --progress quiet --profile demo --profile tests down -v --remove-orphans

## demo: start a clean chain and play the scenarios (one command). LANGUAGE=nl for Dutch
# First `up`, then `play`: also with `make -j` the demo does not start against half a chain
demo: up
	@$(MAKE) --no-print-directory play

## up: start the emulators, broker and cleaner from a clean state
up:
	$(DOWN)
	$(COMPOSE) up -d --build --wait

## play: play the scenarios against the running chain
play:
	@$(COMPOSE) run --rm -e LANGUAGE demo

## recording: record the demo with VHS (demo/demo.tape) and turn it into a gif for the README
## vhs also exits with 0 when the demo crashes: grep therefore checks the text output.
recording: up
	LANGUAGE=en vhs demo/demo.tape
	grep -q "Every scenario gave the outcome from the design" demo/recording.txt
	! grep -E -q "Traceback|departs from the design" demo/recording.txt
	ffmpeg -nostdin -y -loglevel error -i docs/images/demo.mp4 \
		-vf "fps=6,scale=1100:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=24:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" \
		docs/images/demo.gif

## integration: the integration tests against the chain in compose (tokens over HTTP, JWKS discovery)
integration:
	$(DOWN)
	$(COMPOSE) up -d --build --wait
	$(COMPOSE) run --rm tests

## test: unit tests on the host (the Terraform comparison runs once terraform init has been done)
test:
	uv run pytest -m "not integration"

## lint: ruff, formatting and type checks
lint:
	uv run ruff check .
	uv run ruff format --check .
	uv run ty check src tests

## terraform: formatting and validation of the example module (no backend, no Azure login)
terraform:
	terraform -chdir=terraform fmt -check -recursive
	terraform -chdir=terraform init -backend=false -input=false
	terraform -chdir=terraform validate

check: lint terraform test integration

## down: stop the chain and delete its volumes
down:
	$(DOWN)
