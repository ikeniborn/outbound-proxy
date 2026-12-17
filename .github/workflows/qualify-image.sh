#!/usr/bin/env bash
# Keep the trusted checkout as the working directory for workflow and pin verification.
set -euo pipefail

[[ "$GITHUB_REF" == refs/heads/master && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
case "$GITHUB_EVENT_NAME" in
  workflow_run|workflow_dispatch) exec target/debug/xtask qualify ;;
  *) exit 1 ;;
esac
