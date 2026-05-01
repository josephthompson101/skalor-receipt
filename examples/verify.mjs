// Five-line example.
//
// Verify any Skalor receipt — fully offline after a one-time JWKS fetch.
// Run:  node examples/verify.mjs <receipt>
//
// The `@skalor/receipt` package has no runtime dependencies. It uses Node's
// built-in Web Crypto (`globalThis.crypto.subtle`) for Ed25519 verification.

import { fetchSkalorJWKS, verifySkalorReceipt } from "../dist/index.js"

const receipt = process.argv[2]
if (!receipt) {
  console.error("Usage: node examples/verify.mjs <receipt>")
  process.exit(1)
}

const jwks = await fetchSkalorJWKS()
const result = await verifySkalorReceipt(receipt, jwks)

if (!result.valid) {
  console.error("✗ Invalid:", result.error)
  process.exit(1)
}

console.log("✓ Valid receipt")
console.log("  agent:    ", result.payload.agent_id)
console.log("  merchant: ", result.payload.merchant)
console.log("  amount:   ", `$${result.payload.amount_usd} ${result.payload.currency}`)
console.log("  decision: ", result.payload.decision)
console.log("  gates:    ", result.payload.gates.join(", "))
console.log("  network:  ", result.payload.settlement_network ?? "off-chain")
