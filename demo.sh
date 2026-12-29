#!/usr/bin/env bash
# One command from the repository root. Builds the prover, runs the local
# setup if the proving key is missing, and executes the demo.
set -euo pipefail
cd "$(dirname "$0")"
bash protocol/demo.sh
