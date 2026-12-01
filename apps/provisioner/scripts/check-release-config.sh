#!/bin/sh
set -eu
cd "$SRCROOT/.."
exec "$NODE_BINARY" scripts/configure-service.cjs --check --production
