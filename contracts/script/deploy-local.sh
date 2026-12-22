#!/usr/bin/env bash
set -euo pipefail

RPC_URL="${RPC_URL:-http://127.0.0.1:8545}"
cd "$(dirname "$0")/.."

chain_id="$(cast chain-id --rpc-url "$RPC_URL")"
if [[ "$chain_id" != "31337" ]]; then
  echo "deploy-local.sh only targets a local anvil node (chain id 31337), got $chain_id" >&2
  exit 1
fi

mapfile -t accounts < <(cast rpc --rpc-url "$RPC_URL" eth_accounts | tr -d '[]" ' | tr ',' '\n')
if (( ${#accounts[@]} < 4 )); then
  echo "anvil must expose at least 4 unlocked accounts" >&2
  exit 1
fi

export HASHDOCKET_ADMIN="${accounts[0]}"
export HASHDOCKET_GOVERNOR="${accounts[1]}"
export HASHDOCKET_GUARDIAN="${accounts[2]}"
export HASHDOCKET_RELAYER="${accounts[3]}"
export HASHDOCKET_ADMIN_DELAY="${HASHDOCKET_ADMIN_DELAY:-0}"
export HASHDOCKET_KEY_ACTIVATION_DELAY="${HASHDOCKET_KEY_ACTIVATION_DELAY:-0}"

forge script script/Deploy.s.sol:Deploy \
  --rpc-url "$RPC_URL" \
  --broadcast \
  --unlocked \
  --sender "$HASHDOCKET_ADMIN"

cat "deployments/${chain_id}.json"
