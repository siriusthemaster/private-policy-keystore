#!/usr/bin/env bash
# Build the prover and, when the proving key is missing, run the local trusted setup.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/usr/local/go/bin:${HOME}/.foundry/bin:${HOME}/.local/bin:${PATH}"

need() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "missing $1" >&2
    exit 1
  fi
}

need go
need forge
need anvil
need python3

if [[ ! -f lib/forge-std/src/Test.sol ]]; then
  git -C .. submodule update --init --recursive
fi

if ! python3 -c 'from Crypto.Hash import keccak' >/dev/null 2>&1; then
  python3 -m pip install --user pycryptodome
fi

(cd prover && go build -o /tmp/ppk ./cmd/ppk)
if [[ ! -f prover/keys/proving.key || ! -f prover/keys/circuit.ccs ]]; then
  echo "proving key missing; running setup"
  (cd prover && /tmp/ppk setup keys)
fi
cp prover/keys/Groth16Verifier.sol contracts/verifier/Groth16Verifier.sol
