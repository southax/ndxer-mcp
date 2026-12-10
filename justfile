# Every check runs in Docker; no host Python is needed. `just ci-local` is the gate.
set shell := ["bash", "-euo", "pipefail", "-c"]

image := "ndxer-mcp:local"
test_image := "ndxer-mcp:test"
python_image := "python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"

default:
    @just --list

# Runtime image.
build:
    docker build --target runtime -t {{image}} .

# Test image (dev dependencies, source and tests baked in).
_test-image:
    docker build --target test -t {{test_image}} .

lint: _test-image
    docker run --rm {{test_image}} sh -c 'ruff check . && ruff format --check .'

typecheck: _test-image
    docker run --rm {{test_image}} mypy

pytest: _test-image
    docker run --rm {{test_image}} pytest

gate: lint typecheck pytest

# Gate, runtime image, and a smoke test that the image starts and prints its version.
ci-local: gate build
    docker run --rm {{image}} --version | grep -Eq '^ndxer-mcp [0-9]+\.[0-9]+\.[0-9]+'
    @echo "ci-local: ok"

# Regenerate uv.lock inside a container (needs the network for the package index).
lock:
    docker build --target lock -t ndxer-mcp:lock .
    docker run --rm --user "$(id -u):$(id -g)" -v "$PWD":/work ndxer-mcp:lock lock

# Compare the keyless live OpenAPI document with the snapshot. Network use; not part of ci-local.
contract-live:
    docker run --rm -v "$PWD/contract":/contract:ro {{python_image}} python -I -c \
      'import json,sys,urllib.request as u; live=json.load(u.urlopen("https://api.ndxer.com/v1/openapi.json", timeout=30)); snap=json.load(open("/contract/openapi.json")); sys.exit(0 if live==snap else "contract differs from the live openapi.json")'
