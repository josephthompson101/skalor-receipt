// ─────────────────────────────────────────────────────────────────────────────
// Skalor receipt — type definitions
// ─────────────────────────────────────────────────────────────────────────────

/** Runtime attestation block — the Gate 0 instruction-provenance binding. */
export interface RuntimeAttestationBlock {
  v: 1
  /** Vendor-namespaced model id (e.g. "anthropic/claude-3-5-sonnet"). */
  model: string
  model_family?: string
  /** SHA-256 of the system prompt the agent ran. Computed in the operator's browser. */
  system_prompt_sha256: string
  /** SHA-256 over the canonicalised tool definitions. */
  tool_set_sha256: string
  tool_count?: number
  mcp_servers?: Array<{ name: string; version: string; sha256?: string }>
  captured_at: string
  captured_by: string
  source: "explicit_config" | "sdk_introspected" | "proxy_inferred"
}

/** Status of the Gate 0 attestation check. */
export type RuntimeAttestationStatus =
  | "match"
  | "drift_model"
  | "drift_prompt"
  | "drift_tools"
  | "drift_mcp"
  | "missing"
  | "not_required"

/** Transaction attestation receipt payload (skalor_v1 / skalor_v2). */
export interface AttestationPayload {
  v: 1 | 2
  iss: string
  kid: string
  tx_id: string
  agent_id: string
  organization_id: string
  merchant: string
  amount_usd: number
  currency: string
  decision: "approved" | "denied" | "pending_human_approval"
  denial_reason: string | null
  policy_hash: string
  intent: string
  /** Ordered list of fiduciary gate predicates that fired during clearance. */
  gates: string[]
  timestamp: string
  settlement_tx_hash: string | null
  settlement_network: "tempo" | "base" | "canton" | "off-chain" | null
  // v2-only — Gate 0 Provenance Attestation
  runtime_attestation?: RuntimeAttestationBlock
  runtime_attestation_status?: RuntimeAttestationStatus
}

/** Bureau score receipt payload (skalor_bureau_v1). */
export interface BureauScorePayload {
  v: 1
  iss: string
  kid: string
  agent_id: string
  /** did:key identifier when the agent has one — null otherwise. */
  mpp_did: string | null
  /** ISO 8601. When the score was signed. */
  issued_at: string
  /** ISO 8601. When the receipt should be considered stale. */
  expires_at: string
  score: {
    bureau_score: number | null
    bureau_tier:
      | "AAA"
      | "AA"
      | "A"
      | "BBB"
      | "BB"
      | "B"
      | "CCC"
      | "UNRATED"
    weighted_quality: number | null
  }
  components: {
    approval_quality: number | null
    gate6_history_quality: number | null
    gate0_attestation_quality: number | null
    settlement_quality: number | null
    gate6_enforcement_quality: number | null
    tenure_quality: number | null
  }
  raw: {
    total_cleared: number
    total_denied: number
    settlement_failure_count: number
    days_since_first_tx: number | null
    has_gate0_attestation: boolean
    gate6_enforcement_mode: string | null
  }
}

export interface JWK {
  kty: string
  crv: string
  kid: string
  alg?: string
  use?: string
  x: string
}

export interface JWKS {
  keys: JWK[]
}

export interface VerificationResult<P> {
  valid: boolean
  payload: P | null
  error: string | null
}

export type AttestationVerificationResult = VerificationResult<AttestationPayload>
export type BureauVerificationResult = VerificationResult<BureauScorePayload>
