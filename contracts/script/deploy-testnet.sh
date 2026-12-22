#!/usr/bin/env bash
set -euo pipefail

: "${RPC_URL:?set RPC_URL to the testnet RPC endpoint}"
: "${DEPLOYER_ACCOUNT:?set DEPLOYER_ACCOUNT to a Foundry keystore account name (cast wallet import)}"
: "${HASHDOCKET_ADMIN:?}" "${HASHDOCKET_GOVERNOR:?}" "${HASHDOCKET_GUARDIAN:?}" "${HASHDOCKET_RELAYER:?}"
cd "$(dirname "$0")/.."

chain_id="$(cast chain-id --rpc-url "$RPC_URL")"
case "$chain_id" in
  84532|421614|11155111) ;;
  *)
    echo "deploy-testnet.sh only targets Base Sepolia (84532), Arbitrum Sepolia (421614) or Sepolia (11155111), got $chain_id" >&2
    exit 1
    ;;
esac

verify_args=()
if [[ -n "${ETHERSCAN_API_KEY:-}" ]]; then
  verify_args=(--verify)
fi

forge script script/Deploy.s.sol:Deploy \
  --rpc-url "$RPC_URL" \
  --account "$DEPLOYER_ACCOUNT" \
  --broadcast \
  "${verify_args[@]}"
