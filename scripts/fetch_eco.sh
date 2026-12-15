#!/usr/bin/env bash
# Fetch the real-world corpus the ecosystem check runs on: AWS's public sample templates (Apache-2.0), pinned.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d corpus-eco/awsct/.git ] && { echo "corpus-eco/awsct already present"; exit 0; }
mkdir -p corpus-eco/awsct && cd corpus-eco/awsct
git init -q && git remote add origin https://github.com/aws-cloudformation/aws-cloudformation-templates.git
git fetch -q --depth 1 origin a0f43bc6d20813052892546f445037cf84c75b54
git checkout -q FETCH_HEAD && git log -1 --format='fetched %h %ad' --date=short
