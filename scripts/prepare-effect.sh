#!/usr/bin/env sh

# Clones the Effect source at the version this project depends on, for API reference.
# Keep effect_tag in step with the `effect` version in package.json.

set -eu

repo_dir=".repos/effect"
repo_url="https://github.com/Effect-TS/effect"
effect_tag="effect@3.22.1"

if [ -d "$repo_dir/.git" ]; then
  exit 0
fi

mkdir -p ".repos"
git clone --depth 1 --branch "$effect_tag" "$repo_url" "$repo_dir"
