# CapabilityID

**Identity is a keypair. Login is a signed challenge. Authorisation is a
capability token you can only ever narrow — no passwords, no central
identity provider.**

Crazy Concepts "Future Stack" — a small, working experiment in what
identity could look like if it were designed today instead of inherited
from passwords and IdPs. Research toy, honest limits below.

**Live demo:** https://geltraxgt.github.io/capability-id/ — create an
identity, log in by signing a challenge, get a capability token,
delegate a narrowed subset to another identity (try widening it — the
chain rejects it), use it with proof-of-possession, then revoke it and
watch verification fail. Real secp256k1 Schnorr in your browser
(BigInt), keys never leave page memory.

![CapabilityID demo flow](docs/screenshots/flow.gif)

## The idea

- **Identity = keypair.** Generated locally, no registration. Your id
  (`cid1…`) is a fingerprint of your public key. Possession of the
  private key *is* the identity.
- **Login = signed challenge.** The service sends a one-time nonce; you
  sign it. No password database to breach, no credential stuffing, no
  IdP outage locking everyone out.
- **Authorisation = attenuable capability tokens.** An issuer grants
  scoped rights (`read:docs`, `write:docs`) for a short lifetime. The
  holder can delegate a **strict subset** — fewer scopes, shorter
  expiry — to another identity, offline, without asking the issuer.
  Attenuation can never widen: verifiers check monotonic weakening
  across the whole signature chain. "My agent may read these docs for
  the next hour" becomes a local operation instead of an OAuth dance.
- **Not bearer tokens.** Presenting a token requires proof of
  possession: a fresh signature by the current holder key. A stolen
  token without the key is useless.
- **Revocation = short lifetimes + gossip.** Tokens live minutes to
  hours; signed revocation notices propagate peer-to-peer as a
  grow-only set. Eventual, not instant — lifetimes are chosen
  accordingly.

Full protocol: [SPEC.md](SPEC.md) (RFC-style: threat model, token
format, attenuation rules, security considerations).

## Quickstart

```python
from capability_id.identity import Identity
from capability_id.challenge import make_challenge, sign_challenge, verify_challenge
from capability_id.tokens import issue, attenuate, verify_token, check_scope, prove, verify_pop
from capability_id.revocation import RevocationSet, make_revocation
import hashlib

me, api, agent = Identity.generate(), Identity.generate(), Identity.generate()

# Login: sign the service's challenge
resp = sign_challenge(me, make_challenge("api.example"))
assert verify_challenge(resp, "api.example") == me.pub_hex

# Grant, then delegate a narrowed subset to an agent
token = issue(api, me.pub_hex, "api.example", ["read:docs", "write:docs"], ttl=3600)
delegated = attenuate(token, me, agent.pub_hex, scope=["read:docs"])  # exp can only shrink too

eff = verify_token(delegated, "api.example")
assert check_scope(eff, "read:docs") and not check_scope(eff, "write:docs")

# Use it: proof of possession over the request
digest = hashlib.sha256(b"GET /docs/42").hexdigest()
proof = prove(agent, delegated, digest, nonce_hex="00" * 16)
verify_pop(delegated, proof, digest, nonce_hex="00" * 16)

# Revoke: signed notice, gossiped between verifiers
revocations = RevocationSet()
revocations.add(make_revocation(api, token))
verify_token(delegated, "api.example", revocations=revocations)  # raises ValueError
```

Run the tests and benchmark:

```bash
python3 -m unittest discover -s tests -v
python3 -m capability_id.bench
```

## Benchmark vs JWT

Equivalent claims (same issuer/subject/audience/scope/iat/exp/jti),
measured 2026-12-12 on this VM, Python 3.12, median of 30 rounds.
HS256 JWT built and verified for real (HMAC-SHA256); RS256 figure is
constructed wire bytes with a 256-byte placeholder signature — size
only, labelled as such.

| artefact | wire bytes | verify (median) |
|---|---:|---:|
| CapabilityID root token | 587 | 97.6 ms |
| CapabilityID +1 attenuation | 1,023 | — |
| CapabilityID +2 attenuations | 1,470 | 316.7 ms |
| CapabilityID +2 att. + proof-of-possession | 1,470 | 409.1 ms |
| JWT HS256 (real HMAC) | 465 | 0.018 ms |
| JWT RS256 (placeholder sig, size only) | 764 | — |

Read honestly: CapabilityID tokens are **bigger** than HS256 JWTs
(JSON chain + 64-byte signatures per delegation hop), and the
pure-Python reference verifier is **thousands of times slower** than
one HMAC — that is reference-implementation speed, not protocol cost.
A native secp256k1 verify is tens of microseconds; the meaningful
ratios here are ≈1 signature check per chain link. What the extra
bytes buy: offline delegation that can only narrow, and
proof-of-possession instead of bearer secrecy. JWTs buy compactness
and speed, at the cost of a shared secret (HS256) or an issuer
round-trip for every delegation.

## How it works

- **Crypto:** secp256k1 Schnorr, x-only even-y `R`, deterministic
  HMAC-SHA256 nonces, domain-separated tags per purpose
  (`CapabilityID/v1/challenge`, `/token`, `/attenuate`, `/pop`,
  `/revoke`). Pure Python stdlib, **reference speed, not
  constant-time**, not audited.
- **Attenuation chain:** each delegation block signs the hash of the
  token state before it, so blocks can't be spliced or reordered;
  verifiers enforce continuity and monotonic weakening of scope and
  expiry.
- **Web demo:** the same scheme implemented in vanilla JS with BigInt
  (interoperable formats and tags), zero external resources.
- 80 tests: forgery rejection, replay, expiry, widening attempts
  (local and forged), chain breaks, revocation gossip, PoP misuse.

## Honest limits

- **Key management is unsolved** — storage, backup, recovery, device
  loss. Losing the key loses the identity. This is the hard part of
  passwordless identity and CapabilityID does not solve it.
- **Reference crypto:** pure Python, not constant-time, unaudited.
  Never protect a real system with this code.
- **No discovery/naming:** a `cid1` fingerprint is not a human name;
  mapping names to keys needs a directory or web-of-trust.
- **Revocation is eventual:** gossip latency + token lifetime bound it.
- **Linkability:** public keys are stable identifiers; no anonymous
  credentials or selective disclosure.

## What it could become

Hardware-backed keys with social recovery; name resolution via
web-of-trust; anonymous capability presentations (blind signatures /
ZK) so delegation isn't linkable; a native verifier and compact binary
encoding to close the size/speed gap; agent-to-agent delegation as a
first-class primitive — every AI agent holding narrow, expiring,
revocable capabilities instead of your API keys.

MIT licence. Built under GeltraxGT as part of Crazy Concepts.
