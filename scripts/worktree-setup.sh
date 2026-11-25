#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT=$(git rev-parse --git-common-dir | sed -E 's|/\.git$|/|; s|^\.git$|\.|; s|/+$||; s|^\.$|'"$(pwd)"'|')

ln -sfn "$PROJECT_ROOT/.env" ".env"

devenv shell --offline -- sh -c '\
pnpm install --frozen-lockfile --prefer-offline \
&& pnpm --dir playground db:regenerate'
