import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { canonicalJson, sha256, sha256Json } from "./canonical.js";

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

function computeManifestHash(manifest) {
  return sha256Json(manifest);
}

function canonicalPayload({ version = 1, runId, rootHash, eventCount, manifestHash }) {
  if (version === 2) {
    return canonicalJson({
      version: 2,
      algorithm: "ed25519",
      runId,
      rootHash,
      eventCount,
      manifestHash,
    });
  }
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

  const manifestHash = computeManifestHash(reader.manifest);
  const payload = canonicalPayload({
    version: 2,
    runId: reader.manifest.runId,
    rootHash: integrity.rootHash,
    eventCount: integrity.eventCount,
    manifestHash,
  });
  const signature = sign(null, Buffer.from(payload, "utf8"), privKey).toString("base64");

  const doc = {
    version: 2,
    algorithm: "ed25519",
    runId: reader.manifest.runId,
    rootHash: integrity.rootHash,
    eventCount: integrity.eventCount,
    manifestHash,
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

  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return { ok: false, sigPath, errors: [`Invalid ${SIGNATURE_FILE}: expected a JSON object`] };
  }

  const integrity = reader.verify();
  if (!integrity.ok) {
    errors.push(...integrity.errors);
  }

  const isV2 = doc.version === 2 || doc.manifestHash !== undefined;
  if (doc.version !== undefined && doc.version !== 1 && doc.version !== 2) {
    errors.push(`Unsupported signature version: ${doc.version}`);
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
  if (isV2) {
    if (doc.version !== 2 || typeof doc.manifestHash !== "string" || !/^[0-9a-f]{64}$/.test(doc.manifestHash)) {
      errors.push("Invalid v2 signature manifestHash");
    } else {
      const actualManifestHash = computeManifestHash(reader.manifest);
      if (doc.manifestHash !== actualManifestHash) {
        errors.push(
          `manifestHash mismatch (signature=${doc.manifestHash.slice(0, 12)}, manifest=${actualManifestHash.slice(0, 12)})`,
        );
      }
    }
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
      const payload = canonicalPayload(
        isV2
          ? {
              version: 2,
              runId: doc.runId,
              rootHash: doc.rootHash,
              eventCount: doc.eventCount,
              manifestHash: doc.manifestHash,
            }
          : {
              version: 1,
              runId: doc.runId,
              rootHash: doc.rootHash,
              eventCount: doc.eventCount,
            },
      );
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
    version: isV2 ? 2 : 1,
    algorithm: doc.algorithm,
    runId: doc.runId,
    rootHash: doc.rootHash,
    eventCount: doc.eventCount,
    ...(isV2 ? { manifestHash: doc.manifestHash } : {}),
    signedAt: doc.signedAt,
    publicKeyFingerprint: fingerprint ?? doc.publicKeyFingerprint ?? null,
    errors,
  };
}
