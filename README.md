# @skalor/receipt

**Verify Skalor fiduciary attestation receipts. Offline. Zero runtime dependencies.**

A Skalor receipt is an Ed25519 signature over a cleared AI-agent payment. It binds a
transaction to:

- the **fiduciary predicates** that fired during gate clearance (kill switch, OFAC,
  vendor allowlist, per-tx, daily, KYA-tier HITL, behavioral anomaly),
- the **runtime attestation** of the agent that initiated it — model + system prompt +
  tool set, hashed in the operator's browser (Skalor never sees the raw prompt),
- and the **settlement evidence** — chain, network, tx hash where applicable.

Anyone holding the published JWKS can verify a Skalor receipt without contacting
Skalor's servers. That's the point: the receipt is the trust anchor; Skalor is the
reference implementation that mints them.

> Lives at `josephthompson101/skalor` &rarr; `/skalor-receipt`.  
> Drop-in copy `src/verify.ts` + `src/types.ts` into your codebase and you have a verifier with no runtime dependencies — see [Drop-in copy](#drop-in-copy-no-install). The `@skalor/receipt` npm publish is staged for when the spec stabilises.

```ts
import { fetchSkalorJWKS, verifySkalorReceipt } from "@skalor/receipt"

const jwks = await fetchSkalorJWKS() // one-time fetch from skalor.xyz/.well-known
const result = await verifySkalorReceipt(receipt, jwks)

if (!result.valid) throw new Error(`Invalid receipt: ${result.error}`)

const { agent_id, merchant, amount_usd, decision, gates, settlement_network } = result.payload
```

## Receipt format

```
skalor_v1.<base64url-payload>.<base64url-ed25519-signature>
skalor_v2.<base64url-payload>.<base64url-ed25519-signature>   ← includes Gate 0 attestation
skalor_bureau_v1.<base64url-payload>.<base64url-ed25519-signature>   ← KYA score receipt
```

The payload is plain JSON. Decode the middle segment with `base64url` and you have a
human-readable record of the transaction. The signature is over the raw payload bytes.

### Attestation payload (transactions)

| Field                    | Type                                           | Notes                                                     |
| ------------------------ | ---------------------------------------------- | --------------------------------------------------------- |
| `v`                      | `1` \| `2`                                     | `2` includes `runtime_attestation` (Gate 0)               |
| `iss`                    | `"skalor.xyz"`                                 | Issuer — must match `expectedIssuer` (default `skalor.xyz`) |
| `kid`                    | `string`                                       | Signing key id — must match a key in the JWKS              |
| `tx_id`                  | `string`                                       | Skalor transaction id                                      |
| `agent_id`               | `string`                                       | Per-org agent identifier                                   |
| `organization_id`        | `string`                                       | Org operating the agent                                    |
| `merchant`               | `string`                                       | Counterparty domain or address                             |
| `amount_usd`             | `number`                                       |                                                           |
| `currency`               | `string`                                       | `USD`, `USDC`, `PathUSD`, …                               |
| `decision`               | `"approved"` \| `"denied"` \| `"pending_human_approval"` |                                                |
| `denial_reason`          | `string \| null`                               | Predicate code if denied                                   |
| `gates`                  | `string[]`                                     | Ordered list of predicates that fired                      |
| `policy_hash`            | `string`                                       | SHA-256 of the agent's mandate at clearance time           |
| `intent`                 | `string`                                       | Operator-supplied reasoning string                         |
| `timestamp`              | `string` (ISO 8601)                            |                                                           |
| `settlement_tx_hash`     | `string \| null`                               | On-chain hash where applicable                             |
| `settlement_network`     | `"tempo"` \| `"base"` \| `"canton"` \| `"off-chain"` \| `null` |                                          |
| `runtime_attestation`    | `object` (v2 only)                             | Model / prompt / tool-set hashes — see types.ts            |
| `runtime_attestation_status` | `"match"` \| `"drift_*"` \| `"missing"` \| `"not_required"` (v2 only) |                              |

### Verification semantics

`verifySkalorReceipt` returns `{ valid, payload, error }` and:

1. Decodes the receipt prefix → payload bytes → signature bytes.
2. Looks up the signing key by `kid` in the JWKS.
3. Verifies the Ed25519 signature over the raw payload bytes (Web Crypto).
4. Checks the issuer matches.
5. Optionally enforces `maxAgeSeconds`.

If any step fails, `valid: false` is returned with a human-readable `error`.

The verification is fully offline after the JWKS fetch — no further network call hits
Skalor. The JWKS is cached in-memory for 24h.

## API

```ts
fetchSkalorJWKS(url?: string): Promise<JWKS>

verifySkalorReceipt(
  receipt: string,
  jwks: JWKS,
  opts?: { maxAgeSeconds?: number; expectedIssuer?: string },
): Promise<{ valid: boolean; payload: AttestationPayload | null; error: string | null }>

verifySkalorBureauReceipt(
  receipt: string,
  jwks: JWKS,
  opts?: { allowExpired?: boolean; expectedIssuer?: string },
): Promise<{ valid: boolean; payload: BureauScorePayload | null; error: string | null }>
```

## Why this exists

Skalor runs the **fiduciary engine** — seven gate predicates that enforce mandate,
compliance, and behavioral checks before an AI-agent payment clears. The receipt is the
**proof** that those gates fired. We publish it in a format anyone can verify without
trusting our servers, our company, or our ongoing existence: open spec, open verifier,
open public key.

The downstream consequence is that *anyone* — a counterparty, a regulator, a
cross-org Bureau — can audit a Skalor-cleared payment offline. The hosted reference
implementation at [skalor.xyz](https://skalor.xyz) mints the canonical receipts; this
package is what lets the rest of the world verify them.

For more on the protocol design and the full gate predicate spec, see
[skalor.xyz/protocol](https://skalor.xyz/protocol).

## Drop-in copy (no install)

If you'd rather not add a dependency, the verifier is a single file with no runtime
deps. Copy `src/verify.ts` and `src/types.ts` into your codebase. Both files compile
under any `tsc` ≥ 5 and run on Node ≥ 20 (Web Crypto is global) or any modern browser.

## License

MIT — see [LICENSE](./LICENSE).
