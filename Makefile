SHELL := /bin/sh

NODE ?= node
NPM ?= npm
HOST ?= 127.0.0.1
PORT ?= 3000

.DEFAULT_GOAL := help
.PHONY: help all install build start start-stdio doctor doctor-mcp test check clean

help:
	@printf 'R2REA\n\n'
	@printf 'Usage: make <target>\n\n'
	@printf '  %-14s %s\n' 'install' 'Install locked dependencies with npm ci'
	@printf '  %-14s %s\n' 'build' 'Build the cached development artifacts'
	@printf '  %-14s %s\n' 'start' 'Build, then serve MCP over HTTP (default 127.0.0.1:3000)'
	@printf '  %-14s %s\n' 'start-stdio' 'Serve MCP over stdio (for an MCP client)'
	@printf '  %-14s %s\n' 'doctor' 'Check the radare2 provider'
	@printf '  %-14s %s\n' 'doctor-mcp' 'Check MCP startup and tool inventory'
	@printf '  %-14s %s\n' 'test' 'Run the focused test set'
	@printf '  %-14s %s\n' 'check' 'Run fast typecheck and lint checks'
	@printf '  %-14s %s\n' 'clean' 'Remove dist/'
	@printf '\nOverride host or port with HOST=... PORT=...\n'

all: build

install:
	$(NPM) ci

build:
	$(NPM) run build:cached

start: build
	@printf 'Serving R2REA MCP at http://%s:%s/mcp\n' '$(HOST)' '$(PORT)'
	exec $(NODE) scripts/rea.mjs mcp --http --host '$(HOST)' --port '$(PORT)'

start-stdio:
	exec $(NODE) scripts/rea.mjs mcp

doctor:
	$(NODE) scripts/rea.mjs doctor --provider radare2

doctor-mcp:
	$(NODE) scripts/rea.mjs mcp doctor

test:
	$(NPM) test

check:
	$(NPM) run check:fast

clean:
	$(NODE) scripts/clean-build-output.mjs
