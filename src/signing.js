import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { canonicalJson, sha256 } from "./canonical.js";

/**
 * Zero-dependency Ed25519 signing and verification for blackbox cassettes.
 * Signs `{ algorithm, runId, rootHash, eventCount }` into `signature.json` so
 * third parties can verify both hash-chain integrity and recorder provenance.
 */

export const SIGNATURE_FILE = "signature.json";

export function publicKeyFingerprint(publicKeyInput) {
  const pubKey =
    publicKeyInput && typeof publicKeyInput === "object" && publicKeyInput.type === "public"
      ? publicKeyInput
      : createPublicKey(publicKeyInput);
  const der = pubKey.export({ type: "spki", format: "der" });
  return sha256(der).slice(0, 16);
}

export function generateSigningKeypair(outDir = ".blackbox/keys") {
  const dir = resolve(outDir);
  mkdirSync(dir, { recursive: true });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const privateKeyPath = join(dir, "blackbox-ed25519.key");
  const publicKeyPath = join(dir, "blackbox-ed25519.pub");
  writeFileSync(privateKeyPath, privateKey, { mode: 0o600 });
  writeFileSync(publicKeyPath, publicKey, { mode: 0o644 });
  return {
    dir,
    privateKeyPath,
    publicKeyPath,
    fingerprint: publicKeyFingerprint(publicKey),
  };
}

function resolvePem(pemOrPath) {
  const s = String(pemOrPath ?? "");
  if (s.includes("-----BEGIN ")) return s;
  return readFileSync(resolve(s), "utf8");
}

function canonicalPayload({ runId, rootHash, eventCount }) {
  return canonicalJson({
    algorithm: "ed25519",
    runId,
    rootHash,
    eventCount,
  });
}

export function signCassette(reader, privateKeyPemOrPath) {
  const integrity = reader.verify();
  if (!integrity.ok) {
    throw new Error(`Refusing to sign tampered cassette ${reader.dir}: ${integrity.errors.join("; ")}`);
  }

  const privKey = createPrivateKey(resolvePem(privateKeyPemOrPath));
  if (privKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`Expected Ed25519 private key, got ${privKey.asymmetricKeyType}.`);
  }
  const pubKeyPem = createPublicKey(privKey).export({ type: "spki", format: "pem" });
  const fingerprint = publicKeyFingerprint(pubKeyPem);

  const payload = canonicalPayload({
    runId: reader.manifest.runId,
    rootHash: integrity.rootHash,
    eventCount: integrity.eventCount,
  });
  const signature = sign(null, Buffer.from(payload, "utf8"), privKey).toString("base64");

  const doc = {
    algorithm: "ed25519",
    runId: reader.manifest.runId,
    rootHash: integrity.rootHash,
    eventCount: integrity.eventCount,
    signedAt: new Date().toISOString(),
    publicKeyFingerprint: fingerprint,
    signature,
  };

  const sigPath = join(reader.dir, SIGNATURE_FILE);
  writeFileSync(sigPath, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 });
  return { sigPath, ...doc };
}

export function verifyCassetteSignature(reader, publicKeyPemOrPath) {
  const errors = [];
  const sigPath = join(reader.dir, SIGNATURE_FILE);
  if (!existsSync(sigPath)) {
    return {
      ok: false,
      sigPath,
      errors: [`Missing ${SIGNATURE_FILE} in ${reader.dir}`],
    };
  }

  let doc;
  try {
    doc = JSON.parse(readFileSync(sigPath, "utf8"));
  } catch (err) {
    return { ok: false, sigPath, errors: [`Invalid ${SIGNATURE_FILE}: ${err.message}`] };
  }

  const integrity = reader.verify();
  if (!integrity.ok) {
    errors.push(...integrity.errors);
  }

  if (doc.algorithm !== "ed25519") {
    errors.push(`Unsupported signature algorithm: ${doc.algorithm}`);
  }
  if (doc.runId !== reader.manifest.runId) {
    errors.push(`runId mismatch (signature=${doc.runId}, manifest=${reader.manifest.runId})`);
  }
  if (doc.rootHash !== integrity.rootHash) {
    errors.push(`rootHash mismatch (signature=${String(doc.rootHash).slice(0, 12)}, computed=${String(integrity.rootHash).slice(0, 12)})`);
  }
  if (doc.eventCount !== integrity.eventCount) {
    errors.push(`eventCount mismatch (signature=${doc.eventCount}, computed=${integrity.eventCount})`);
  }

  let pubKey;
  let fingerprint = null;
  try {
    pubKey = createPublicKey(resolvePem(publicKeyPemOrPath));
    if (pubKey.asymmetricKeyType !== "ed25519") {
      errors.push(`Expected Ed25519 public key, got ${pubKey.asymmetricKeyType}`);
    } else {
      fingerprint = publicKeyFingerprint(pubKey);
      if (doc.publicKeyFingerprint && doc.publicKeyFingerprint !== fingerprint) {
        errors.push(`Public key fingerprint mismatch (signature=${doc.publicKeyFingerprint}, key=${fingerprint})`);
      }
      const payload = canonicalPayload({
        runId: doc.runId,
        rootHash: doc.rootHash,
        eventCount: doc.eventCount,
      });
      const okSig = verify(
        null,
        Buffer.from(payload, "utf8"),
        pubKey,
        Buffer.from(String(doc.signature ?? ""), "base64"),
      );
      if (!okSig) errors.push("Ed25519 signature verification failed");
    }
  } catch (err) {
    errors.push(`Failed to verify signature: ${err.message}`);
  }

  return {
    ok: errors.length === 0,
    sigPath,
    algorithm: doc.algorithm,
    runId: doc.runId,
    rootHash: doc.rootHash,
    eventCount: doc.eventCount,
    signedAt: doc.signedAt,
    publicKeyFingerprint: fingerprint ?? doc.publicKeyFingerprint ?? null,
    errors,
  };
}
