#!/usr/bin/env bash
# Builds the documentation site into docs/build, and fails on warnings such as a broken link.
# Needs Retype: npm install --global retypeapp@4.6.0
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
rm -rf build
retype build 2>&1 | tee build.log
# "retype build --strict" would do this, but needs a license.
grep -qE '^ *0 errors' build.log && grep -qE '^ *0 warnings' build.log
