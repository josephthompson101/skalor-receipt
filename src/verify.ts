import type {
  AttestationPayload,
  AttestationVerificationResult,
  BureauScorePayload,
  BureauVerificationResult,
  JWKS,
} from "./types.js"

const DEFAULT_JWKS_URL = "https://skalor.xyz/.well-known/skalor-key.json"
const JWKS_CACHE_MS = 24 * 60 * 60 * 1000

interface JWKSCacheEntry {
  jwks: JWKS
  fetchedAt: number
}
const _jwksCache = new Map<string, JWKSCacheEntry>()

/**
 * Fetch Skalor's published JWKS. Cached in-memory for 24 hours.
 *
 * The verifier is deliberately offline after this one call: a counterparty
 * can verify any number of receipts without ever reaching skalor.xyz again.
 *
 * @param url Override when testing against a staging environment.
 */
export async function fetchSkalorJWKS(url: string = DEFAULT_JWKS_URL): Promise<JWKS> {
  const cached = _jwksCache.get(url)
  if (cached && Date.now() - cached.fetchedAt < JWKS_CACHE_MS) {
    return cached.jwks
  }
  const res = await fetch(url, {
    headers: { Accept: "application/jwk-set+json, application/json" },
  })
  if (!res.ok) throw new Error(`JWKS fetch failed: HTTP ${res.status}`)
  const jwks = (await res.json()) as JWKS
  if (!jwks.keys || !Array.isArray(jwks.keys) || jwks.keys.length === 0) {
    throw new Error("JWKS response missing keys[]")
  }
  _jwksCache.set(url, { jwks, fetchedAt: Date.now() })
  return jwks
}

function base64urlDecode(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/")
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

async function verifyEd25519(
  payloadBytes: Uint8Array,
  sigBytes: Uint8Array,
  rawPublicKey: Uint8Array,
): Promise<boolean> {
  const publicKey = await crypto.subtle.importKey(
    "raw",
    rawPublicKey,
    { name: "Ed25519" },
    false,
    ["verify"],
  )
  return crypto.subtle.verify("Ed25519", publicKey, sigBytes, payloadBytes)
}

interface DecodedReceipt<P> {
  payload: P
  payloadBytes: Uint8Array
  sigBytes: Uint8Array
}

function decodeReceipt<P>(
  receipt: string,
  expectedPrefixes: readonly string[],
): DecodedReceipt<P> | { error: string } {
  let rest: string | null = null
  for (const prefix of expectedPrefixes) {
    if (receipt.startsWith(prefix)) {
      rest = receipt.slice(prefix.length)
      break
    }
  }
  if (rest === null) {
    return { error: `Unrecognised receipt prefix (expected one of: ${expectedPrefixes.join(", ")})` }
  }
  const dot = rest.lastIndexOf(".")
  if (dot < 0) return { error: "Malformed receipt: missing signature segment" }

  let payloadBytes: Uint8Array
  let sigBytes: Uint8Array
  try {
    payloadBytes = base64urlDecode(rest.slice(0, dot))
    sigBytes = base64urlDecode(rest.slice(dot + 1))
  } catch (err) {
    return { error: `Malformed receipt: base64url decode failed (${(err as Error).message})` }
  }

  let payload: P
  try {
    payload = JSON.parse(new TextDecoder().decode(payloadBytes)) as P
  } catch (err) {
    return { error: `Malformed payload: not valid JSON (${(err as Error).message})` }
  }

  return { payload, payloadBytes, sigBytes }
}

// ─────────────────────────────────────────────────────────────────────────────
// Transaction attestation receipts (skalor_v1 / skalor_v2)
// ─────────────────────────────────────────────────────────────────────────────

export interface VerifyOptions {
  /** Reject receipts older than this many seconds. Default: no limit. */
  maxAgeSeconds?: number
  /** Expected issuer. Default: "skalor.xyz". */
  expectedIssuer?: string
}

/**
 * Verify a Skalor transaction attestation receipt.
 *
 * Receipt format: `skalor_v1.<base64url-payload>.<base64url-ed25519-sig>`
 * (or `skalor_v2.…` for receipts that include Gate 0 runtime attestation).
 *
 * Verification is fully offline after the JWKS has been fetched once.
 * No network call hits Skalor.
 */
export async function verifySkalorReceipt(
  receipt: string,
  jwks: JWKS,
  opts: VerifyOptions = {},
): Promise<AttestationVerificationResult> {
  const decoded = decodeReceipt<AttestationPayload>(receipt, [
    "skalor_v2.",
    "skalor_v1.",
  ])
  if ("error" in decoded) {
    return { valid: false, payload: null, error: decoded.error }
  }
  const { payload, payloadBytes, sigBytes } = decoded

  const key = jwks.keys.find((k) => k.kid === payload.kid)
  if (!key) {
    return { valid: false, payload: null, error: `Unknown signing key id: ${payload.kid}` }
  }
  if (key.kty !== "OKP" || key.crv !== "Ed25519") {
    return { valid: false, payload: null, error: `Unsupported key type: ${key.kty}/${key.crv}` }
  }

  let sigOk: boolean
  try {
    sigOk = await verifyEd25519(payloadBytes, sigBytes, base64urlDecode(key.x))
  } catch (err) {
    return { valid: false, payload: null, error: `Crypto error: ${(err as Error).message}` }
  }
  if (!sigOk) {
    return { valid: false, payload: null, error: "Invalid signature" }
  }

  const expectedIss = opts.expectedIssuer ?? "skalor.xyz"
  if (payload.iss !== expectedIss) {
    return {
      valid: false,
      payload,
      error: `Unexpected issuer: ${payload.iss} (expected ${expectedIss})`,
    }
  }

  if (opts.maxAgeSeconds !== undefined) {
    const ageMs = Date.now() - new Date(payload.timestamp).getTime()
    if (ageMs > opts.maxAgeSeconds * 1000) {
      return {
        valid: false,
        payload,
        error: `Receipt expired: ${Math.floor(ageMs / 1000)}s old, max ${opts.maxAgeSeconds}s`,
      }
    }
  }

  return { valid: true, payload, error: null }
}

/** Alias for the "attestation" naming preference. */
export const verifySkalorAttestation = verifySkalorReceipt

// ─────────────────────────────────────────────────────────────────────────────
// Bureau score receipts (skalor_bureau_v1)
// ─────────────────────────────────────────────────────────────────────────────

export interface VerifyBureauOptions {
  /** Accept receipts whose expires_at is in the past. Default: false. */
  allowExpired?: boolean
  /** Expected issuer. Default: "skalor.xyz". */
  expectedIssuer?: string
}

/**
 * Verify a Skalor Bureau Score receipt.
 *
 * Same Ed25519 key + JWKS as `verifySkalorReceipt`. Bureau receipts carry
 * a per-agent KYA score, not a transaction decision. They include an
 * `expires_at` field and are rejected by default once stale.
 */
export async function verifySkalorBureauReceipt(
  receipt: string,
  jwks: JWKS,
  opts: VerifyBureauOptions = {},
): Promise<BureauVerificationResult> {
  const decoded = decodeReceipt<BureauScorePayload>(receipt, ["skalor_bureau_v1."])
  if ("error" in decoded) {
    return { valid: false, payload: null, error: decoded.error }
  }
  const { payload, payloadBytes, sigBytes } = decoded

  const key = jwks.keys.find((k) => k.kid === payload.kid)
  if (!key) {
    return { valid: false, payload: null, error: `Unknown signing key id: ${payload.kid}` }
  }
  if (key.kty !== "OKP" || key.crv !== "Ed25519") {
    return { valid: false, payload: null, error: `Unsupported key type: ${key.kty}/${key.crv}` }
  }

  let sigOk: boolean
  try {
    sigOk = await verifyEd25519(payloadBytes, sigBytes, base64urlDecode(key.x))
  } catch (err) {
    return { valid: false, payload: null, error: `Crypto error: ${(err as Error).message}` }
  }
  if (!sigOk) {
    return { valid: false, payload: null, error: "Invalid signature" }
  }

  const expectedIss = opts.expectedIssuer ?? "skalor.xyz"
  if (payload.iss !== expectedIss) {
    return {
      valid: false,
      payload,
      error: `Unexpected issuer: ${payload.iss} (expected ${expectedIss})`,
    }
  }

  if (!opts.allowExpired) {
    const expiresAtMs = new Date(payload.expires_at).getTime()
    if (Number.isFinite(expiresAtMs) && Date.now() > expiresAtMs) {
      return {
        valid: false,
        payload,
        error: `Receipt expired at ${payload.expires_at}; pass { allowExpired: true } to accept stale receipts`,
      }
    }
  }

  return { valid: true, payload, error: null }
}
