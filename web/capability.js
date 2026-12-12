"use strict";
/*
 * CapabilityID web demo — vanilla JS, zero external resources.
 *
 * Real secp256k1 Schnorr with BigInt, same scheme as CONTRACT.md / SPEC.md:
 *   even-y x-only R, e = SHA256("CapabilityID/v1/sig" || R.x || P_compressed || m) mod n,
 *   s = k + e*x (mod n), signature = R.x(32) || s(32).
 * Deterministic nonce: RFC6979-style HMAC-SHA256 (key = private-key bytes,
 * msg = "CapabilityID/v1/sig" || m), reduced mod n, counter retry if zero.
 * SHA-256 is a compact pure-JS implementation (not crypto.subtle) so the
 * demo works from file:// as well as https GitHub Pages (crypto.subtle
 * requires a secure context). Randomness for keys/nonces uses
 * crypto.getRandomValues.
 *
 * Reference crypto: NOT constant-time, not audited. Research toy.
 * Private keys live only in page memory.
 */

/* ---------------- byte helpers ---------------- */
const enc = new TextEncoder();
function utf8(s) { return enc.encode(s); }
function concatBytes(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
function bytesToHex(b) {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}
function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) {
    throw new Error("invalid hex");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function randomBytes(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}
function base64url(bytes) {
  let bin = "";
  for (const x of bytes) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32(bytes) {
  let bits = 0, val = 0, out = "";
  for (const byte of bytes) {
    val = (val << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}

/* ---------------- pure-JS SHA-256 ---------------- */
const SHA256_K = [
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];
function sha256(msg) {
  const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const bitLen = msg.length * 8;
  const padded = new Uint8Array((((msg.length + 9 + 63) >> 6) << 6));
  padded.set(msg);
  padded[msg.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 4, bitLen >>> 0);
  dv.setUint32(padded.length - 8, Math.floor(bitLen / 4294967296));
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let block = 0; block < padded.length; block += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(block + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >>> 3);
      const s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >>> 10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) | 0;
    }
    let [a,b,c,d,e,f,g,h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
      const S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h=g; g=f; f=e; e=(d+t1)|0; d=c; c=b; b=a; a=(t1+t2)|0;
    }
    H[0]=(H[0]+a)|0; H[1]=(H[1]+b)|0; H[2]=(H[2]+c)|0; H[3]=(H[3]+d)|0;
    H[4]=(H[4]+e)|0; H[5]=(H[5]+f)|0; H[6]=(H[6]+g)|0; H[7]=(H[7]+h)|0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  H.forEach((v, i) => odv.setUint32(i * 4, v >>> 0));
  return out;
}
function hmacSha256(key, msg) {
  let k = key.length > 64 ? sha256(key) : key;
  const block = new Uint8Array(64);
  block.set(k);
  const ipad = block.map((x) => x ^ 0x36);
  const opad = block.map((x) => x ^ 0x5c);
  return sha256(concatBytes(opad, sha256(concatBytes(ipad, msg))));
}

/* ---------------- canonical JSON ---------------- */
/* Sorted keys, no spaces — matches Python json.dumps(sort_keys=True,
   separators=(",", ":"), ensure_ascii=False). */
function stringifyCanonical(value) {
  if (value === null || typeof value === "number" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(stringifyCanonical).join(",") + "]";
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + stringifyCanonical(value[k])).join(",") + "}";
}
function canonicalBytes(obj) { return utf8(stringifyCanonical(obj)); }

/* ---------------- secp256k1 (BigInt, reference speed) ---------------- */
const P_FIELD = (1n << 256n) - (1n << 32n) - 977n;
const N_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const G_POINT = {
  x: 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n,
  y: 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n,
};
function mod(a, m) { const r = a % m; return r >= 0n ? r : r + m; }
function modPow(base, exp, m) {
  let result = 1n, b = mod(base, m), e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}
function modInv(a, m) { return modPow(a, m - 2n, m); } /* m prime */
function pointAdd(p1, p2) {
  if (p1 === null) return p2;
  if (p2 === null) return p1;
  let lam;
  if (p1.x === p2.x) {
    if (mod(p1.y + p2.y, P_FIELD) === 0n) return null;
    lam = mod(3n * p1.x * p1.x * modInv(2n * p1.y, P_FIELD), P_FIELD);
  } else {
    lam = mod((p2.y - p1.y) * modInv(p2.x - p1.x, P_FIELD), P_FIELD);
  }
  const x = mod(lam * lam - p1.x - p2.x, P_FIELD);
  const y = mod(lam * (p1.x - x) - p1.y, P_FIELD);
  return { x, y };
}
/* Jacobian coordinates for scalar multiplication: one modular inverse at
   the end instead of one per point addition (still not constant-time). */
function jacDouble(p) {
  if (p === null || p.y === 0n) return null;
  const ySq = mod(p.y * p.y, P_FIELD);
  const s = mod(4n * p.x * ySq, P_FIELD);
  const m = mod(3n * p.x * p.x, P_FIELD);
  const x = mod(m * m - 2n * s, P_FIELD);
  const y = mod(m * (s - x) - 8n * ySq * ySq, P_FIELD);
  return { x, y, z: mod(2n * p.y * p.z, P_FIELD) };
}
function jacAdd(p1, p2) {
  if (p1 === null) return p2;
  if (p2 === null) return p1;
  const z1Sq = mod(p1.z * p1.z, P_FIELD);
  const z2Sq = mod(p2.z * p2.z, P_FIELD);
  const u1 = mod(p1.x * z2Sq, P_FIELD);
  const u2 = mod(p2.x * z1Sq, P_FIELD);
  const s1 = mod(p1.y * p2.z * z2Sq, P_FIELD);
  const s2 = mod(p2.y * p1.z * z1Sq, P_FIELD);
  if (u1 === u2) return s1 === s2 ? jacDouble(p1) : null;
  const h = mod(u2 - u1, P_FIELD);
  const r = mod(s2 - s1, P_FIELD);
  const hSq = mod(h * h, P_FIELD);
  const hCu = mod(h * hSq, P_FIELD);
  const x = mod(r * r - hCu - 2n * u1 * hSq, P_FIELD);
  const y = mod(r * (u1 * hSq - x) - s1 * hCu, P_FIELD);
  return { x, y, z: mod(h * p1.z * p2.z, P_FIELD) };
}
function pointMul(k, point) {
  let scalar = mod(k, N_ORDER);
  let result = null;
  let addend = { x: point.x, y: point.y, z: 1n };
  while (scalar > 0n) {
    if (scalar & 1n) result = jacAdd(result, addend);
    addend = jacDouble(addend);
    scalar >>= 1n;
  }
  if (result === null) return null;
  const zInv = modInv(result.z, P_FIELD);
  const zInvSq = mod(zInv * zInv, P_FIELD);
  return {
    x: mod(result.x * zInvSq, P_FIELD),
    y: mod(result.y * zInvSq * zInv, P_FIELD),
  };
}
function intTo32(n) {
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 31; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}
function bytesToInt(b) {
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  return v;
}
function compressPoint(point) {
  return concatBytes(new Uint8Array([point.y % 2n === 0n ? 0x02 : 0x03]), intTo32(point.x));
}
function decompressPoint(bytes) {
  if (bytes.length !== 33 || (bytes[0] !== 0x02 && bytes[0] !== 0x03)) {
    throw new Error("invalid compressed public key");
  }
  const x = bytesToInt(bytes.slice(1));
  if (x >= P_FIELD) throw new Error("public key x out of range");
  const y = liftX(x, bytes[0] === 0x03);
  if (y === null) throw new Error("public key not on curve");
  return { x, y };
}
function liftX(x, wantOdd) {
  if (x >= P_FIELD) return null;
  const ySq = mod(x * x * x + 7n, P_FIELD);
  let y = modPow(ySq, (P_FIELD + 1n) / 4n, P_FIELD);
  if (mod(y * y, P_FIELD) !== ySq) return null;
  if ((y % 2n === 1n) !== wantOdd) y = P_FIELD - y;
  return y;
}

/* ---------------- identity + Schnorr ---------------- */
const TAG_SIG = "CapabilityID/v1/sig";
const TAG_CHALLENGE = "CapabilityID/v1/challenge";
const TAG_TOKEN = "CapabilityID/v1/token";
const TAG_ATTENUATE = "CapabilityID/v1/attenuate";
const TAG_POP = "CapabilityID/v1/pop";
const TAG_REVOKE = "CapabilityID/v1/revoke";

function createIdentity() {
  let x;
  do { x = bytesToInt(randomBytes(32)); } while (x === 0n || x >= N_ORDER);
  const pubPoint = pointMul(x, G_POINT);
  const pubBytes = compressPoint(pubPoint);
  const cid = "cid1" + base32(sha256(pubBytes).slice(0, 16)).toLowerCase();
  return { priv: x, pubPoint, pubBytes, pubHex: bytesToHex(pubBytes), cid };
}
function sign(identity, message) {
  /* Deterministic nonce via HMAC-SHA256 (contract construction). */
  let k = 0n;
  for (let counter = 0; k === 0n; counter++) {
    const extra = counter === 0 ? new Uint8Array(0) : new Uint8Array([counter]);
    k = mod(bytesToInt(hmacSha256(intTo32(identity.priv),
      concatBytes(utf8(TAG_SIG), message, extra))), N_ORDER);
  }
  let R = pointMul(k, G_POINT);
  if (R.y % 2n === 1n) { k = N_ORDER - k; R = { x: R.x, y: P_FIELD - R.y }; }
  const e = mod(bytesToInt(sha256(concatBytes(
    utf8(TAG_SIG), intTo32(R.x), identity.pubBytes, message))), N_ORDER);
  const s = mod(k + e * identity.priv, N_ORDER);
  return bytesToHex(concatBytes(intTo32(R.x), intTo32(s)));
}
function verify(pubHex, message, sigHex) {
  try {
    const pubBytes = hexToBytes(pubHex);
    const pubPoint = decompressPoint(pubBytes);
    const sig = hexToBytes(sigHex);
    if (sig.length !== 64) return false;
    const rx = bytesToInt(sig.slice(0, 32));
    const s = bytesToInt(sig.slice(32));
    if (rx >= P_FIELD || s >= N_ORDER) return false;
    const ry = liftX(rx, false); /* even-y R */
    if (ry === null) return false;
    const e = mod(bytesToInt(sha256(concatBytes(
      utf8(TAG_SIG), intTo32(rx), pubBytes, message))), N_ORDER);
    const lhs = pointMul(s, G_POINT);
    const rhs = pointAdd({ x: rx, y: ry }, pointMul(e, pubPoint));
    return lhs !== null && rhs !== null && lhs.x === rhs.x && lhs.y === rhs.y;
  } catch (_) {
    return false;
  }
}

/* ---------------- scope grammar ---------------- */
function scopeCovers(grant, request) {
  const gi = grant.indexOf(":"), ri = request.indexOf(":");
  if (gi < 0 || ri < 0) return false;
  if (grant.slice(0, gi) !== request.slice(0, ri)) return false;
  const gRes = grant.slice(gi + 1), rRes = request.slice(ri + 1);
  if (gRes === "*" || gRes === rRes) return true;
  if (gRes.endsWith("/*") && rRes.startsWith(gRes.slice(0, -1))) return true;
  return false;
}
function scopeSubset(requested, granted) {
  return requested.every((r) => granted.some((g) => scopeCovers(g, r)));
}

/* ---------------- tokens / attenuation / revocation ---------------- */
function nowSec() { return Math.floor(Date.now() / 1000); }

function issueToken(issuer, holderPubHex, aud, scope, ttl) {
  const iat = nowSec();
  const token = {
    v: 1, iss: issuer.pubHex, sub: holderPubHex, aud,
    scope: scope.slice(), iat, exp: iat + ttl,
    jti: bytesToHex(randomBytes(8)), cav: [],
  };
  token.sig = sign(issuer, concatBytes(utf8(TAG_TOKEN), canonicalBytes(token)));
  return token;
}
function encodeToken(token) { return base64url(canonicalBytes(token)); }

function attenuate(token, holder, toPubHex, scope, exp) {
  /* Local widening check first — mirrors contract: must raise if widening. */
  const prevScope = token.cav.length ? token.cav[token.cav.length - 1].scope : token.scope;
  const prevExp = token.cav.length ? token.cav[token.cav.length - 1].exp : token.exp;
  const newScope = scope || prevScope.slice();
  const newExp = exp === undefined || exp === null ? prevExp : exp;
  if (!scopeSubset(newScope, prevScope)) {
    throw new Error("attenuation would widen scope: " + newScope.join(", ") +
      " is not covered by " + prevScope.join(", "));
  }
  if (newExp > prevExp) throw new Error("attenuation would extend expiry beyond " + prevExp);
  const block = { by: holder.pubHex, to: toPubHex, scope: newScope, exp: newExp };
  const priorHash = sha256(canonicalBytes(token)); /* token with cav = prior blocks, sig included */
  block.sig = sign(holder, concatBytes(utf8(TAG_ATTENUATE), priorHash, canonicalBytes(block)));
  const out = JSON.parse(JSON.stringify(token));
  out.cav = token.cav.concat([block]);
  return out;
}

function verifyToken(token, aud, revocations) {
  const now = nowSec();
  if (token.v !== 1) throw new Error("unsupported token version");
  if (token.aud !== aud) throw new Error("audience mismatch: " + token.aud + " != " + aud);
  const root = Object.assign({}, token); delete root.sig;
  /* Root sig covers the token as issued (cav as it was then: empty for a
     fresh token; attenuations append blocks afterwards, so re-derive the
     root payload with cav stripped to the issued form). */
  const rootPayload = Object.assign({}, root, { cav: [] });
  if (!verify(token.iss, concatBytes(utf8(TAG_TOKEN), canonicalBytes(rootPayload)), token.sig)) {
    throw new Error("invalid issuer signature");
  }
  let holder = token.sub, scope = token.scope, exp = token.exp;
  let prior = Object.assign({}, token, { cav: [] });
  for (const block of token.cav) {
    if (block.by !== holder) throw new Error("chain continuity broken: block.by != current holder");
    if (!scopeSubset(block.scope, scope)) throw new Error("attenuation widened scope");
    if (block.exp > exp) throw new Error("attenuation extended expiry");
    const blockSans = Object.assign({}, block); delete blockSans.sig;
    const msg = concatBytes(utf8(TAG_ATTENUATE),
      sha256(canonicalBytes(prior)), canonicalBytes(blockSans));
    if (!verify(block.by, msg, block.sig)) throw new Error("invalid attenuation signature");
    holder = block.to; scope = block.scope; exp = Math.min(exp, block.exp);
    prior = Object.assign({}, prior, { cav: prior.cav.concat([block]) });
  }
  if (now > exp) throw new Error("token expired");
  if (revocations && revocations.has(token.jti)) throw new Error("token revoked (jti " + token.jti + ")");
  return { holder, scope, exp, iss: token.iss, jti: token.jti };
}

function provePossession(holder, token, requestDigestHex, nonceHex) {
  const ts = nowSec();
  const msg = concatBytes(utf8(TAG_POP), sha256(canonicalBytes(token)),
    hexToBytes(requestDigestHex), hexToBytes(nonceHex), utf8(String(ts)));
  return { pub: holder.pubHex, sig: sign(holder, msg), ts };
}
function verifyPop(token, proof, requestDigestHex, nonceHex) {
  const effective = verifyToken(token, token.aud, null);
  if (proof.pub !== effective.holder) throw new Error("proof of possession by wrong holder");
  if (Math.abs(nowSec() - proof.ts) > 120) throw new Error("proof of possession stale");
  const msg = concatBytes(utf8(TAG_POP), sha256(canonicalBytes(token)),
    hexToBytes(requestDigestHex), hexToBytes(nonceHex), utf8(String(proof.ts)));
  if (!verify(proof.pub, msg, proof.sig)) throw new Error("invalid proof-of-possession signature");
  return effective;
}

function makeRevocation(issuer, token) {
  const notice = { v: 1, jti: token.jti, iss: issuer.pubHex, iat: nowSec(), exp: token.exp };
  notice.sig = sign(issuer, concatBytes(utf8(TAG_REVOKE), canonicalBytes(notice)));
  return notice;
}
function verifyRevocation(notice) {
  const sans = Object.assign({}, notice); delete sans.sig;
  return notice.v === 1 && nowSec() <= notice.exp &&
    verify(notice.iss, concatBytes(utf8(TAG_REVOKE), canonicalBytes(sans)), notice.sig);
}

/* ---------------- interactive flow ---------------- */
if (typeof document !== "undefined") {
  const $ = (id) => document.getElementById(id);
  const trunc = (hex, n) => hex.slice(0, n || 16) + "…";
  const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  const state = {};
  const AUD = "api.example";

  function setStatus(text) { $("flow-status").textContent = text; }
  function show(id, html) { $(id).innerHTML = html; }
  function ok(text) { return '<p class="result ok">✓ ' + esc(text) + "</p>"; }
  function bad(text) { return '<p class="result bad">✗ ' + esc(text) + "</p>"; }
  function pre(obj) {
    return "<pre>" + esc(typeof obj === "string" ? obj : JSON.stringify(obj, null, 2)) + "</pre>";
  }
  function enable(id) { $(id).disabled = false; }
  function disable(id) { $(id).disabled = true; }

  function reset() {
    Object.keys(state).forEach((k) => delete state[k]);
    ["step1-output","step2-output","step3-output","step4-output","step5-output","step6-output"]
      .forEach((id) => { $(id).innerHTML = ""; });
    enable("step1-btn");
    ["step2-btn","tamper-btn","step3-btn","step4-btn","widen-btn","step5-btn","step6-btn"]
      .forEach(disable);
    setStatus("Step 1 of 6: create an identity.");
  }

  $("step1-btn").addEventListener("click", () => {
    state.alice = createIdentity();
    show("step1-output",
      ok("Identity created (private key stays in page memory)") +
      pre("cid:  " + state.alice.cid + "\npub:  " + trunc(state.alice.pubHex, 24) +
          "  (33-byte compressed secp256k1, truncated)"));
    disable("step1-btn"); enable("step2-btn");
    setStatus("Step 2 of 6: sign the login challenge.");
  });

  $("step2-btn").addEventListener("click", () => {
    const iat = nowSec();
    state.challenge = { v: 1, aud: AUD, nonce: bytesToHex(randomBytes(32)),
      iat, exp: iat + 120, ctx: "login" };
    const msg = concatBytes(utf8(TAG_CHALLENGE), canonicalBytes(state.challenge));
    state.challengeSig = sign(state.alice, msg);
    const valid = verify(state.alice.pubHex, msg, state.challengeSig);
    show("step2-output",
      (valid ? ok("Verified — login accepted, no password sent")
             : bad("Verification failed")) +
      pre({ challenge: state.challenge, pub: trunc(state.alice.pubHex, 24),
            sig: trunc(state.challengeSig, 32) }));
    disable("step2-btn"); enable("tamper-btn"); enable("step3-btn");
    setStatus("Step 3 of 6: issuer grants a capability (or tamper first).");
  });

  $("tamper-btn").addEventListener("click", () => {
    const forged = Object.assign({}, state.challenge, { aud: "evil.example" });
    const msg = concatBytes(utf8(TAG_CHALLENGE), canonicalBytes(forged));
    const valid = verify(state.alice.pubHex, msg, state.challengeSig);
    show("step2-output",
      (valid ? ok("Verified (unexpected!)")
             : bad("Rejected — tampered challenge (aud changed to evil.example) does not match the signature")) +
      pre({ tampered_challenge: forged, sig: trunc(state.challengeSig, 32) }));
    disable("tamper-btn");
  });

  $("step3-btn").addEventListener("click", () => {
    state.issuer = createIdentity();
    state.token = issueToken(state.issuer, state.alice.pubHex, AUD,
      ["read:docs", "write:docs"], 3600);
    const wire = encodeToken(state.token);
    show("step3-output",
      ok("Token issued by api.example to " + state.alice.cid) +
      pre(state.token) +
      pre("wire (base64url canonical JSON): " + wire.length + " bytes\n" + trunc(wire, 72)));
    disable("step3-btn"); enable("step4-btn");
    setStatus("Step 4 of 6: attenuate and delegate.");
  });

  $("step4-btn").addEventListener("click", () => {
    state.delegate = createIdentity();
    const exp = Math.min(state.token.exp, nowSec() + 600);
    state.delegated = attenuate(state.token, state.alice, state.delegate.pubHex,
      ["read:docs"], exp);
    const wire = encodeToken(state.delegated);
    show("step4-output",
      ok("Delegated narrower capability to " + state.delegate.cid +
         " — read:docs only, 10 minutes") +
      pre(state.delegated.cav[0]) +
      pre("wire: " + wire.length + " bytes"));
    disable("step4-btn"); enable("widen-btn"); enable("step5-btn");
    setStatus("Step 5 of 6: use the token (or try widening first).");
  });

  $("widen-btn").addEventListener("click", () => {
    try {
      attenuate(state.delegated, state.delegate, state.delegate.pubHex,
        ["write:admin"], nowSec() + 600);
      show("step4-output", ok("Widening accepted (unexpected!)"));
    } catch (err) {
      show("step4-output",
        bad("Rejected — widening refused: " + err.message) +
        pre("attempted scope: [write:admin]\nheld scope:      [read:docs]"));
    }
    disable("widen-btn");
  });

  $("step5-btn").addEventListener("click", () => {
    const digest = bytesToHex(sha256(utf8("GET /docs/report")));
    const nonce = bytesToHex(randomBytes(16));
    const proof = provePossession(state.delegate, state.delegated, digest, nonce);
    try {
      const eff = verifyPop(state.delegated, proof, digest, nonce);
      const lines = ["read:docs", "write:docs", "write:admin"].map((s) =>
        (scopeSubset([s], eff.scope) ? "✓ allowed  " : "✗ denied   ") + s);
      show("step5-output",
        ok("Chain + proof-of-possession verified") +
        pre("request: GET /docs/report\ndigest:  " + trunc(digest, 24) +
            "\nproof:   pub " + trunc(proof.pub, 24) + " sig " + trunc(proof.sig, 32) +
            "\n\neffective permissions (exp " + new Date(eff.exp * 1000).toISOString() + "):\n" +
            lines.join("\n")));
      disable("step5-btn"); enable("step6-btn");
      setStatus("Step 6 of 6: revoke the token.");
    } catch (err) {
      show("step5-output", bad("Rejected — " + err.message));
    }
  });

  $("step6-btn").addEventListener("click", () => {
    const notice = makeRevocation(state.issuer, state.token);
    state.gossip = new Set();
    /* Gossip = set union by jti, after verifying the notice signature. */
    if (verifyRevocation(notice)) state.gossip.add(notice.jti);
    let verdict;
    try {
      verifyToken(state.delegated, AUD, state.gossip);
      verdict = ok("Token still verifies (unexpected!)");
    } catch (err) {
      verdict = bad("Verification now fails — " + err.message);
    }
    show("step6-output", verdict + pre(notice) +
      pre("gossip revocation set: {" + Array.from(state.gossip).join(", ") + "}"));
    disable("step6-btn");
    setStatus("Done. Reset to run it again with fresh keys.");
  });

  $("reset-btn").addEventListener("click", reset);
  reset();
  const loading = $("loading");
  if (loading) loading.remove();
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { sha256, hmacSha256, stringifyCanonical, createIdentity,
    sign, verify, issueToken, attenuate, verifyToken, provePossession,
    verifyPop, makeRevocation, verifyRevocation, scopeCovers, scopeSubset,
    encodeToken, bytesToHex, utf8, pointMul, compressPoint, G_POINT };
}
