// Passkeys (WebAuthn) without dependencies: just enough CBOR to read a new passkey's public key, and the checks that
// an assertion was made by that passkey, on this site, with the user verified (face, fingerprint or PIN), over our challenge.
import { createHash, createPublicKey, verify } from "node:crypto";

export const b64u = (buf) => Buffer.from(buf).toString("base64url");
export const unb64u = (s) => Buffer.from(String(s), "base64url");
const sha256 = (b) => createHash("sha256").update(b).digest();

/** Decode one CBOR item at offset; returns [value, next offset]. Maps come back as Map (COSE keys are integers). */
export function cbor(buf, off = 0) {
  const ib = buf[off++], major = ib >> 5, info = ib & 31;
  let n = info;
  if (info === 24) n = buf[off++];
  else if (info === 25) { n = buf.readUInt16BE(off); off += 2; }
  else if (info === 26) { n = buf.readUInt32BE(off); off += 4; }
  else if (info === 27) { n = Number(buf.readBigUInt64BE(off)); off += 8; }
  else if (info > 27) throw new Error("unsupported CBOR");
  switch (major) {
    case 0: return [n, off];
    case 1: return [-1 - n, off];
    case 2: return [buf.subarray(off, off + n), off + n];
    case 3: return [buf.subarray(off, off + n).toString("utf8"), off + n];
    case 4: { const a = []; for (let i = 0; i < n; i++) { let v; [v, off] = cbor(buf, off); a.push(v); } return [a, off]; }
    case 5: { const m = new Map(); for (let i = 0; i < n; i++) { let k, v; [k, off] = cbor(buf, off); [v, off] = cbor(buf, off); m.set(k, v); } return [m, off]; }
    case 7: return [n === 20 ? false : n === 21 ? true : null, off];
    default: throw new Error("unsupported CBOR");
  }
}

function parseAuthData(ad) {
  if (ad.length < 37) throw new Error("short authenticator data");
  const out = { rpIdHash: ad.subarray(0, 32), flags: ad[32], signCount: ad.readUInt32BE(33) };
  if (out.flags & 0x40) {
    const len = ad.readUInt16BE(53);
    out.credId = ad.subarray(55, 55 + len);
    [out.cose] = cbor(ad, 55 + len);
  }
  return out;
}

function coseToJwk(c) {
  const alg = c.get(3);
  if (c.get(1) === 2 && alg === -7 && c.get(-1) === 1) return { alg, jwk: { kty: "EC", crv: "P-256", x: b64u(c.get(-2)), y: b64u(c.get(-3)) } };
  if (c.get(1) === 3 && alg === -257) return { alg, jwk: { kty: "RSA", n: b64u(c.get(-1)), e: b64u(c.get(-2)) } };
  throw new Error("unsupported passkey algorithm");
}

function checkClient(clientDataJSON, type, challenge, origin) {
  const c = JSON.parse(Buffer.from(clientDataJSON).toString("utf8"));
  if (c.type !== type) throw new Error("wrong ceremony");
  if (c.challenge !== challenge) throw new Error("wrong challenge");
  if (c.origin !== origin || c.crossOrigin === true) throw new Error("wrong origin");
}

function checkAuth(a, rpId) {
  if (!a.rpIdHash.equals(sha256(Buffer.from(rpId)))) throw new Error("wrong site");
  if (!(a.flags & 0x01) || !(a.flags & 0x04)) throw new Error("the passkey did not verify you");
}

/** Registration: returns {id, alg, jwk} to store. challenge is base64url. */
export function verifyRegistration({ clientDataJSON, attestationObject }, { challenge, origin, rpId }) {
  checkClient(unb64u(clientDataJSON), "webauthn.create", challenge, origin);
  const [att] = cbor(unb64u(attestationObject));
  const a = parseAuthData(att.get("authData"));
  checkAuth(a, rpId);
  if (!a.credId) throw new Error("no credential in the registration");
  const k = coseToJwk(a.cose);
  createPublicKey({ key: k.jwk, format: "jwk" }); // throws if the key is not valid
  return { id: b64u(a.credId), ...k };
}

/** Assertion: throws unless the stored passkey signed authenticatorData + hash(clientDataJSON) over our challenge. */
export function verifyAssertion({ clientDataJSON, authenticatorData, signature }, passkey, { challenge, origin, rpId }) {
  const cd = unb64u(clientDataJSON), ad = unb64u(authenticatorData);
  checkClient(cd, "webauthn.get", challenge, origin);
  checkAuth(parseAuthData(ad), rpId);
  const ok = verify("sha256", Buffer.concat([ad, sha256(cd)]), { key: passkey.jwk, format: "jwk" }, unb64u(signature));
  if (!ok) throw new Error("bad passkey signature");
}
