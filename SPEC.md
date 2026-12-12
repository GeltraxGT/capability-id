# CapabilityID Protocol Specification

```
Crazy Concepts "Future Stack"          GeltraxGT
Request for Comments: CID-0001         December 2026
Category: Experimental                 Status: Research toy
```

## Abstract

CapabilityID is a passwordless identity and authorisation protocol.
An identity is a keypair; there is no account registry and no central
identity provider. Login is a signed challenge. Authorisation is carried
by *capability tokens*: signed grants that the holder can attenuate —
delegate a strict subset of permissions, with a shorter lifetime, to
another identity — without contacting the issuer. Revocation combines
short lifetimes with signed revocation notices propagated by gossip.

This document specifies the wire formats and verification rules of the
reference implementation in this repository. It is an experiment, not a
standard, and MUST NOT be used to protect real systems in its current
form (see §9, Security Considerations, and §10, Limitations).

## 1. Terminology

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as in
RFC 2119. *Issuer*: identity that grants a capability. *Holder*: identity
a token is currently delegated to. *Audience* (`aud`): the service a
token or challenge is intended for. *Attenuation*: deriving a weaker
token from a stronger one. *Proof of possession* (PoP): a signature by
the current holder over a fresh request digest.

## 2. Cryptographic core

- Curve: secp256k1. The reference implementation is pure Python,
  reference-speed and **not constant-time**.
- Signatures: Schnorr with x-only `R` (even-y convention), 64 bytes:
  `R.x (32) || s (32)`, where
  `e = SHA256("CapabilityID/v1/sig" || R.x || P_compressed || m) mod n`
  and `s = k + e·x mod n`. Nonces are deterministic (HMAC-SHA256 based).
- Public keys are compressed points, 33 bytes, hex-encoded in JSON.
- Identity identifier: `"cid1" || base32(SHA256(P_compressed)[0:16])`,
  lowercase, no padding. The identifier is a fingerprint for display and
  lookup hints; verifiers MUST always check signatures against the full
  public key, never trust the identifier alone.
- Canonical JSON: UTF-8, keys sorted, no insignificant whitespace.
  Every signed payload is a domain tag concatenated with canonical JSON.

Domain tags: `CapabilityID/v1/sig`, `/challenge`, `/token`,
`/attenuate`, `/pop`, `/revoke`. A signature made for one purpose MUST
NOT verify for another.

## 3. Identity

An identity is generated locally: a private key in `[1, n-1]` from a
CSPRNG and the corresponding public key. There is no registration.
Possession of the private key *is* the identity; losing it loses the
identity, and copying it copies the identity (§10).

## 4. Login: signed challenge

1. The service issues a challenge:
   `{v:1, aud, nonce, iat, exp, ctx:"login"}` with a fresh 32-byte
   nonce and a short lifetime (RECOMMENDED ≤ 120 s).
2. The client signs `"CapabilityID/v1/challenge" || canonical(challenge)`
   and returns `{challenge, pub, sig}`.
3. The service MUST verify the signature, audience and expiry, and MUST
   reject nonce reuse within the challenge lifetime.

No password, shared secret or third party is involved. A successful
login proves control of the key at that moment; session authorisation
SHOULD then be expressed as a capability token (§5), not a cookie bound
to a server-side account.

## 5. Capability tokens

A token is a JSON object; the wire form is base64url of its canonical
JSON encoding:

```json
{"v":1, "iss":"<issuer pub hex>", "sub":"<holder pub hex>",
 "aud":"api.example", "scope":["read:docs","write:docs"],
 "iat":1765000000, "exp":1765003600, "jti":"<16 hex chars>",
 "cav":[], "sig":"<issuer signature hex>"}
```

`sig` is the issuer's signature over
`"CapabilityID/v1/token" || canonical(token without sig)`.
Scopes are `action:resource` strings. A grant `action:*` covers any
resource for that action; `action:prefix/*` covers resources under
`prefix/`. Otherwise matching is exact.

## 6. Attenuation and delegation

The current holder MAY append an attenuation block delegating to another
identity with equal-or-weaker rights:

```json
{"by":"<current holder pub>", "to":"<new holder pub>",
 "scope":["read:docs"], "exp":1765000600, "sig":"<holder signature>"}
```

The block signature covers `"CapabilityID/v1/attenuate" ||
SHA256(canonical(token with prior blocks)) || canonical(block sans sig)`,
binding each block to the exact chain before it.

A verifier MUST check, for the whole chain:

- the root issuer signature, audience, and that the effective expiry
  (the minimum `exp` in the chain) is in the future;
- continuity: the first block's `by` is the root `sub`, and each
  subsequent `by` equals the previous block's `to`;
- monotonic weakening: every block's scope is covered element-wise by
  the previous scope, and every block's `exp` is ≤ the previous `exp`.

Attenuation therefore cannot widen permissions, extend lifetime, or
change audience. Delegation needs no issuer round-trip and works
offline; the chain is self-verifying.

## 7. Using a token: proof of possession

A token alone is not a bearer secret: the presenter MUST prove control
of the current holder key by signing
`"CapabilityID/v1/pop" || SHA256(canonical(token)) || request_digest ||
nonce || timestamp`. Verifiers MUST check the PoP signature, freshness
(RECOMMENDED ≤ 120 s) and that the requested `action:resource` is
covered by the effective scope. A stolen token without the holder key
is useless; a stolen holder key is total compromise of that delegation
(§10).

## 8. Revocation

Two mechanisms, used together:

1. **Short lifetimes.** Tokens SHOULD live minutes to hours. Expiry is
   the primary revocation mechanism and needs no infrastructure.
2. **Revocation gossip.** The issuer MAY publish a signed notice
   `{v:1, jti, iss, iat, exp, sig}` over
   `"CapabilityID/v1/revoke" || canonical(notice sans sig)`. Notices
   form a grow-only set keyed by `jti`; peers merge sets by union
   (gossip), verifying each notice's signature on receipt and pruning
   notices after the token's expiry. A verifier holding a notice for a
   token's `jti` MUST reject that token.

Gossip gives eventual, not instant, revocation: a verifier that has not
yet received a notice will accept the token until expiry. Deployments
MUST choose lifetimes accordingly.

## 9. Security considerations

- **Replay.** Challenges and PoP carry nonces/timestamps; verifiers
  MUST enforce freshness and single-use nonces.
- **Audience confusion.** `aud` is inside every signed payload;
  verifiers MUST check it exactly.
- **Chain splicing.** Each attenuation block signs the hash of the
  preceding token state, so blocks cannot be transplanted between
  tokens or reordered.
- **Scope widening.** Monotonic-weakening checks are mandatory; a
  verifier that skips them accepts forged authority.
- **Key compromise.** There is no recovery and no forward secrecy for
  identity keys. Delegated keys limit blast radius only if the root
  key stays offline.
- **Reference crypto.** The pure-Python implementation is not
  constant-time and has not been audited. Side channels are out of
  scope for this experiment and fatal for production use.

## 10. Limitations and open problems

- **Key management is unsolved.** Storage, backup, recovery, device
  loss, multi-device sync and social recovery are the hard part of
  passwordless identity, and CapabilityID does not solve them.
- **No discovery.** Mapping a human name to a key needs an external
  directory or web-of-trust; the `cid1` fingerprint alone is not a name.
- **Revocation latency** is bounded by gossip speed and token lifetime.
- **Privacy.** Public keys are stable identifiers; presentations are
  linkable. No anonymous credentials or selective disclosure yet.
- **Performance** of the reference implementation is measured in the
  benchmark in this repo; it is not production cryptography.

## 11. What could change

If identity were a keypair by default: no password databases to breach,
no credential stuffing, no IdP outage locking everyone out, and
delegation ("my agent may read these docs for the next hour") becomes a
local, offline, attenuable operation instead of an OAuth dance. The
missing pieces — recovery, naming, hardware-backed keys — are exactly
where future work belongs.

## References

- RFC 2119, Key words for use in RFCs.
- RFC 7519, JSON Web Token (the incumbent this experiment contrasts with).
- Macaroons: Cookies with Contextual Caveats (Birgisson et al., 2014) —
  attenuation lineage; CapabilityID uses signature chains instead of
  chained HMACs so delegation crosses trust boundaries.
- BIP 340, Schnorr Signatures for secp256k1 — x-only convention lineage.
