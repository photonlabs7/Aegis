#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  echo "==> 1. Building Aegis Protocol 30 Soroban contracts..."
  stellar contract build
fi

WASM_DIR="$ROOT_DIR/target/wasm32v1-none/release"
VERIFIER_WASM="$WASM_DIR/aegis_ml_dsa_verifier.wasm"
ACCOUNT_WASM="$WASM_DIR/aegis_pq_account.wasm"
FACTORY_WASM="$WASM_DIR/aegis_pq_factory.wasm"

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  echo "==> 2. Optimizing WASM artifacts..."
  for f in "$VERIFIER_WASM" "$ACCOUNT_WASM" "$FACTORY_WASM"; do
    if stellar contract optimize --wasm "$f" >/dev/null 2>&1; then
      echo "    Optimized: $(basename "$f")"
    else
      echo "    Skipping optimize for $(basename "$f") (using release wasm)"
    fi
  done
fi

# Prefer optimized artifacts when generated
[ -f "${VERIFIER_WASM%.wasm}.optimized.wasm" ] && VERIFIER_WASM="${VERIFIER_WASM%.wasm}.optimized.wasm"
[ -f "${ACCOUNT_WASM%.wasm}.optimized.wasm" ] && ACCOUNT_WASM="${ACCOUNT_WASM%.wasm}.optimized.wasm"
[ -f "${FACTORY_WASM%.wasm}.optimized.wasm" ] && FACTORY_WASM="${FACTORY_WASM%.wasm}.optimized.wasm"

ls -lh "$VERIFIER_WASM" "$ACCOUNT_WASM" "$FACTORY_WASM"

echo "==> 3. Ensuring Testnet deployer identity (aegis-deployer)..."
if ! stellar keys address aegis-deployer >/dev/null 2>&1; then
  stellar keys generate aegis-deployer --network testnet --fund
else
  stellar keys fund aegis-deployer --network testnet >/dev/null 2>&1 || true
fi
DEPLOYER_ADDR="$(stellar keys address aegis-deployer)"
echo "    Deployer: $DEPLOYER_ADDR"

echo "==> 4. Deploying standalone CAP-0087 ml-dsa-verifier contract..."
VERIFIER_ID="$(stellar contract deploy \
  --wasm "$VERIFIER_WASM" \
  --source aegis-deployer \
  --network testnet | tail -n 1 | tr -d '[:space:]')"
echo "    Verifier Contract ID: $VERIFIER_ID"

echo "==> 5. Uploading aegis_pq_account WASM..."
ACCOUNT_WASM_HASH="$(stellar contract upload \
  --wasm "$ACCOUNT_WASM" \
  --source aegis-deployer \
  --network testnet | tail -n 1 | tr -d '[:space:]')"
echo "    Account WASM Hash: $ACCOUNT_WASM_HASH"

echo "==> 6. Deploying deterministic aegis_pq_factory contract..."
FACTORY_ID="$(stellar contract deploy \
  --wasm "$FACTORY_WASM" \
  --source aegis-deployer \
  --network testnet \
  -- \
  --admin "$DEPLOYER_ADDR" \
  --account_wasm_hash "$ACCOUNT_WASM_HASH" \
  --verifier_address "$VERIFIER_ID" | tail -n 1 | tr -d '[:space:]')"
echo "    Factory Contract ID: $FACTORY_ID"

mkdir -p "$ROOT_DIR/deployments"
cat > "$ROOT_DIR/deployments/testnet.json" <<EOF
{
  "network": "testnet",
  "rpcUrl": "https://soroban-testnet.stellar.org",
  "deployedAt": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "deployer": "$DEPLOYER_ADDR",
  "contracts": {
    "mlDsaVerifier": "$VERIFIER_ID",
    "pqFactory": "$FACTORY_ID",
    "pqAccountWasmHash": "$ACCOUNT_WASM_HASH"
  },
  "explorer": {
    "mlDsaVerifier": "https://stellar.expert/explorer/testnet/contract/$VERIFIER_ID",
    "pqFactory": "https://stellar.expert/explorer/testnet/contract/$FACTORY_ID"
  }
}
EOF

echo "==> Saved deployment manifest to deployments/testnet.json"
cat "$ROOT_DIR/deployments/testnet.json"
