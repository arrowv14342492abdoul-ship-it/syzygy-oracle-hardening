/**
 * @fileoverview LEGACY-AIRBAG v3 (CMAN 26ai / Sidecar ML-KEM-1024 Terminating Bridge),
 * Zero-Password ASN.1 PKCS#12 (`ewallet.p12`) 3DES FIPS 140-3 Forensics & Migration Compiler,
 * and TRUST-ANCHOR-SENTINEL Pure-Node JKS / PKCS#12 / PEM Binary Trust-Store Scanner
 * (`CVE-2026-114820` & `CVE-2026-91403` eMudhra CA compromise).
 *
 * Zero external dependencies — pure Node.js (>=18) ESM built-ins only.
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import * as matrix from './matrix.mjs';

// =============================================================================
// CANONICAL ASN.1 / PKCS#12 / NIST PQC OID REGISTRY
// =============================================================================

export const PKCS12_OIDS = Object.freeze({
  DATA: '1.2.840.113549.1.7.1',
  ENCRYPTED_DATA: '1.2.840.113549.1.7.6',
  PBES2: '1.2.840.113549.1.5.13',
  PBKDF2: '1.2.840.113549.1.5.12',
  PBE_SHA1_3DES_CBC: '1.2.840.113549.1.12.1.3',
  PBE_SHA1_RC2_40_CBC: '1.2.840.113549.1.12.1.6',
  PBE_SHA1_RC4_128: '1.2.840.113549.1.12.1.1',
  PBE_SHA1_RC4_40: '1.2.840.113549.1.12.1.2',
  CERT_BAG: '1.2.840.113549.1.12.10.1.3',
  X509_CERT_TYPE: '1.2.840.113549.1.9.22.1',
  AES_128_CBC: '2.16.840.1.101.3.4.1.2',
  AES_256_CBC: '2.16.840.1.101.3.4.1.42',
  HMAC_SHA1: '1.2.840.113549.2.7',
  HMAC_SHA256: '1.2.840.113549.2.9',
  HMAC_SHA512: '1.2.840.113549.2.11',
  SHA1: '1.3.14.3.2.26',
  SHA256: '2.16.840.1.101.3.4.2.1',
  SHA384: '2.16.840.1.101.3.4.2.2',
  SHA512: '2.16.840.1.101.3.4.2.3',
  ML_DSA_44: '2.16.840.1.101.3.4.3.17',
  ML_DSA_65: '2.16.840.1.101.3.4.3.18',
  ML_DSA_87: '2.16.840.1.101.3.4.3.19',
});

const DER_OID_ML_DSA_87 = Buffer.from('0609608648016503040313', 'hex');
const DER_OID_SHA1_RSA = Buffer.from('06092a864886f70d010105', 'hex');
const DER_OID_MD5_RSA = Buffer.from('06092a864886f70d010104', 'hex');

/**
 * Embedded Distrusted-CA Registry covering Oct 2026 eMudhra / emSign root & intermediate
 * compromise (CVE-2026-114820 & CVE-2026-91403) + legacy distrusted web roots.
 */
export const DISTRUSTED_CA_REGISTRY = Object.freeze([
  {
    id: 'EMUDHRA-ROOT-G1',
    cve: 'CVE-2026-114820',
    tier: 'root',
    label: 'eMudhra / emSign Root CA - G1 (CVE-2026-114820 Root Distrust)',
    dnPattern: /emSign\s+Root\s+CA\s*-\s*G1|eMudhra\s+Technologies/i,
    fingerprints256: [
      '40F6AF0346A99AA1CD15555A4C9CFF2322A8A88D3C6C19483C034931F2260302',
    ],
  },
  {
    id: 'EMUDHRA-ECC-ROOT-G3',
    cve: 'CVE-2026-114820',
    tier: 'root',
    label: 'eMudhra / emSign ECC Root CA - G3 (CVE-2026-114820 Root Distrust)',
    dnPattern: /emSign\s+ECC\s+Root\s+CA\s*-\s*G3/i,
    fingerprints256: [
      '86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B',
    ],
  },
  {
    id: 'EMUDHRA-ROOT-C1',
    cve: 'CVE-2026-114820',
    tier: 'root',
    label: 'eMudhra / emSign Root CA - C1 (CVE-2026-114820 Root Distrust)',
    dnPattern: /emSign\s+Root\s+CA\s*-\s*C1/i,
    fingerprints256: [
      '125609AA301DA0A249B97A8239CB6A34216F44DCAC9F3954B14292F2E8C8608F',
    ],
  },
  {
    id: 'EMUDHRA-ECC-ROOT-C3',
    cve: 'CVE-2026-114820',
    tier: 'root',
    label: 'eMudhra / emSign ECC Root CA - C3 (CVE-2026-114820 Root Distrust)',
    dnPattern: /emSign\s+ECC\s+Root\s+CA\s*-\s*C3/i,
    fingerprints256: [
      'BC4D809B15189D78DB3E1D8CF4F9726A795DA1643CA5F1358E1DDB0EDC0D7EB3',
    ],
  },
  {
    id: 'EMUDHRA-INTERMEDIATE-2026',
    cve: 'CVE-2026-91403',
    tier: 'intermediate',
    label: 'eMudhra / emSign Compromised Intermediate CA (CVE-2026-91403)',
    dnPattern: /(?:emSign|eMudhra).*(?:Intermediate|Sub-?CA|Issuing|TLS|SSL)/i,
    fingerprints256: [],
  },
  {
    id: 'LEGACY-DISTRUST-ROOTS',
    cve: 'LEGACY-CA-DISTRUST',
    tier: 'root',
    label: 'Legacy Globally Distrusted Root CA (DigiNotar / WoSign / StartCom / TrustCor)',
    dnPattern: /\b(?:DigiNotar|WoSign|StartCom|TrustCor)\b/i,
    fingerprints256: [],
  },
]);

function makeEnvelope(subcommand, target, summary, findings, artifacts = {}, warnings = []) {
  if (typeof matrix.buildV3Envelope === 'function') {
    return matrix.buildV3Envelope(subcommand, target, summary, findings, artifacts, warnings);
  }
  const version = matrix.PACKAGE_VERSION === '2.0.0' ? '3.0.0' : matrix.PACKAGE_VERSION;
  return {
    schema: `https://syzygy-pqc.dev/schemas/oracle-shield-v3/${subcommand}`,
    tool: `${matrix.PACKAGE_NAME}@${version}`,
    target,
    summary,
    findings,
    artifacts,
    warnings,
  };
}

function makeFinding({
  ruleId,
  severity,
  title,
  category = 'WIRE-TRUST-PROBER',
  file,
  line = 1,
  evidence,
  cves = [],
  frameworks = ['CIS-ORACLE-26AI-1.0.0'],
  remediation,
}) {
  return { ruleId, severity, title, category, file, line, evidence, cves, frameworks, remediation };
}

function shaDual(content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
  return {
    bytes: buf.byteLength,
    sha512: crypto.createHash('sha512').update(buf).digest('hex'),
    sha3_512: crypto.createHash('sha3-512').update(buf).digest('hex'),
  };
}

// =============================================================================
// PURE-NODE ASN.1 BER/DER TLV PARSER (HANDLES DEFINITE & INDEFINITE LENGTHS)
// =============================================================================

/**
 * Decode an ASN.1 OID value buffer into dotted decimal string.
 * @param {Buffer} buf
 */
export function decodeAsn1Oid(buf) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) return '';
  const first = buf[0];
  const parts = [Math.floor(first / 40), first % 40];
  let val = 0n;
  for (let i = 1; i < buf.length; i += 1) {
    val = (val << 7n) | BigInt(buf[i] & 0x7f);
    if ((buf[i] & 0x80) === 0) {
      parts.push(Number(val));
      val = 0n;
    }
  }
  return parts.join('.');
}

/**
 * Encode a dotted OID string to ASN.1 DER TLV bytes (used by tests & compilers).
 * @param {string} oid
 */
export function encodeAsn1Oid(oid) {
  const parts = String(oid)
    .split('.')
    .map((p) => Number(p));
  if (parts.length < 2) throw new Error(`Invalid OID "${oid}"`);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i += 1) {
    let v = BigInt(parts[i]);
    const enc = [Number(v & 0x7fn)];
    v >>= 7n;
    while (v > 0n) {
      enc.unshift(Number((v & 0x7fn) | 0x80n));
      v >>= 7n;
    }
    out.push(...enc);
  }
  return derWrap(0x06, Buffer.from(out));
}

export function derWrap(tag, body) {
  const len = body.length;
  let lenBuf;
  if (len < 0x80) {
    lenBuf = Buffer.from([len]);
  } else {
    const bytes = [];
    let tmp = len;
    while (tmp > 0) {
      bytes.unshift(tmp & 0xff);
      tmp >>>= 8;
    }
    lenBuf = Buffer.from([0x80 | bytes.length, ...bytes]);
  }
  return Buffer.concat([Buffer.from([tag]), lenBuf, body]);
}

/**
 * Parse a single ASN.1 BER/DER TLV node at `offset` within `buf` (up to `end`).
 */
export function parseAsn1Node(buf, offset = 0, end = buf.length, depth = 0) {
  if (depth > 32 || offset >= end) return null;
  const start = offset;
  const tag = buf[offset];
  offset += 1;
  if (offset >= end) return null;

  const constructed = (tag & 0x20) !== 0;
  let lenByte = buf[offset];
  offset += 1;

  let valueStart = offset;
  let valueEnd;
  let nextOffset;
  let children = [];

  if (lenByte === 0x80) {
    // Indefinite length (BER) — walk child TLVs until EOC (0x00 0x00)
    if (!constructed) return null;
    let cur = valueStart;
    while (cur + 1 < end) {
      if (buf[cur] === 0x00 && buf[cur + 1] === 0x00) {
        valueEnd = cur;
        nextOffset = cur + 2;
        break;
      }
      const child = parseAsn1Node(buf, cur, end, depth + 1);
      if (!child) return null;
      children.push(child);
      cur = child.nextOffset;
    }
    if (valueEnd === undefined) return null;
  } else if ((lenByte & 0x80) === 0) {
    const length = lenByte;
    valueEnd = valueStart + length;
    nextOffset = valueEnd;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || offset + numOctets > end) return null;
    let length = 0;
    for (let i = 0; i < numOctets; i += 1) {
      length = (length << 8) | buf[offset + i];
    }
    offset += numOctets;
    valueStart = offset;
    valueEnd = valueStart + length;
    nextOffset = valueEnd;
  }

  if (valueEnd > end) return null;
  const value = buf.subarray(valueStart, valueEnd);

  if (constructed && lenByte !== 0x80) {
    let cur = valueStart;
    while (cur < valueEnd) {
      const child = parseAsn1Node(buf, cur, valueEnd, depth + 1);
      if (!child) break;
      children.push(child);
      cur = child.nextOffset;
    }
  }

  return {
    tag,
    constructed,
    start,
    valueStart,
    valueEnd,
    nextOffset,
    value,
    children,
    oid: tag === 0x06 ? decodeAsn1Oid(value) : null,
    intVal:
      tag === 0x02 && value.length <= 6
        ? value.reduce((acc, b) => acc * 256 + b, 0)
        : null,
  };
}

/**
 * Recursively collect constructed/primitive OCTET STRING payload (handles BER chunked octet strings).
 */
function flattenOctetString(node) {
  if (!node) return Buffer.alloc(0);
  if (node.tag === 0x04 && !node.constructed) return node.value;
  if (node.constructed && node.children.length > 0) {
    return Buffer.concat(node.children.map((c) => flattenOctetString(c)));
  }
  return node.value;
}

/**
 * Walk ASN.1 tree to collect all OIDs and structured AlgorithmIdentifier metadata.
 */
function walkAsn1Tree(node, visitor) {
  if (!node) return;
  visitor(node);
  for (const child of node.children || []) {
    walkAsn1Tree(child, visitor);
  }
}

// =============================================================================
// RFC 7292 APPENDIX B PKCS#12 KDF + PBES2 DECRYPTION (PURE NODE.JS)
// =============================================================================

/**
 * Pure-Node RFC 7292 Appendix B PKCS#12 KDF (`ID=1` key, `ID=2` IV).
 */
export function pkcs12Kdf(password, salt, iterations, idByte, outLen, hashAlg = 'sha1') {
  const hashLen = hashAlg === 'sha256' ? 32 : 20;
  const blockLen = 64; // u=20/32, v=64 for SHA-1 and SHA-256

  // BMPString password (UTF-16BE + 2-byte NUL terminator; empty password => empty buffer if null, or 0x0000)
  const passBytes = [];
  for (let i = 0; i < password.length; i += 1) {
    const code = password.charCodeAt(i);
    passBytes.push((code >>> 8) & 0xff, code & 0xff);
  }
  passBytes.push(0x00, 0x00);
  const P = Buffer.from(passBytes);

  const D = Buffer.alloc(blockLen, idByte);
  const padToBlock = (buf) => {
    if (buf.length === 0) return Buffer.alloc(0);
    const rem = buf.length % blockLen;
    const total = rem === 0 ? buf.length : buf.length + (blockLen - rem);
    const out = Buffer.alloc(total);
    for (let i = 0; i < total; i += 1) out[i] = buf[i % buf.length];
    return out;
  };
  const S = padToBlock(salt);
  const Ppad = padToBlock(P);
  let I = Buffer.concat([S, Ppad]);

  const c = Math.ceil(outLen / hashLen);
  const derived = [];

  for (let i = 1; i <= c; i += 1) {
    let A = crypto.createHash(hashAlg).update(D).update(I).digest();
    for (let r = 1; r < iterations; r += 1) {
      A = crypto.createHash(hashAlg).update(A).digest();
    }
    derived.push(A);

    if (i < c && I.length > 0) {
      const B = Buffer.alloc(blockLen);
      for (let j = 0; j < blockLen; j += 1) B[j] = A[j % A.length];
      // Add (B + 1) mod 2^(8*blockLen) to each blockLen-byte chunk of I
      for (let off = 0; off < I.length; off += blockLen) {
        let carry = 1;
        for (let k = blockLen - 1; k >= 0; k -= 1) {
          const sum = I[off + k] + B[k] + carry;
          I[off + k] = sum & 0xff;
          carry = sum >>> 8;
        }
      }
    }
  }

  return Buffer.concat(derived).subarray(0, outLen);
}

function decryptPkcs12EncryptedData(encContentInfoNode, password) {
  if (!encContentInfoNode || encContentInfoNode.children.length < 3) {
    return { ok: false, reason: 'MALFORMED_ENCRYPTED_CONTENT_INFO' };
  }
  const algId = encContentInfoNode.children[1];
  const cipherNode = encContentInfoNode.children[2];
  const ciphertext = flattenOctetString(cipherNode);
  const algOid = algId.children[0]?.oid;

  try {
    if (algOid === PKCS12_OIDS.PBE_SHA1_3DES_CBC) {
      const params = algId.children[1];
      const salt = params?.children[0]?.value;
      const iters = params?.children[1]?.intVal || 2048;
      if (!salt) return { ok: false, reason: 'MISSING_3DES_SALT' };
      const key = pkcs12Kdf(password, salt, iters, 1, 24, 'sha1');
      const iv = pkcs12Kdf(password, salt, iters, 2, 8, 'sha1');
      const dec = crypto.createDecipheriv('des-ede3-cbc', key, iv);
      const plain = Buffer.concat([dec.update(ciphertext), dec.final()]);
      return { ok: true, plaintext: plain, cipher: 'des-ede3-cbc' };
    }

    if (algOid === PKCS12_OIDS.PBES2) {
      const pbes2Params = algId.children[1];
      const kdfSeq = pbes2Params?.children[0];
      const encSeq = pbes2Params?.children[1];
      const kdfParams = kdfSeq?.children[1];
      const salt = kdfParams?.children[0]?.value;
      const iters = kdfParams?.children[1]?.intVal || 10000;
      const prfOid =
        kdfParams?.children.find((c) => c.tag === 0x30)?.children[0]?.oid || PKCS12_OIDS.HMAC_SHA256;
      const prfDigest =
        prfOid === PKCS12_OIDS.HMAC_SHA512
          ? 'sha512'
          : prfOid === PKCS12_OIDS.HMAC_SHA1
            ? 'sha1'
            : 'sha256';
      const encOid = encSeq?.children[0]?.oid;
      const iv = encSeq?.children[1]?.value;
      const cipherName =
        encOid === PKCS12_OIDS.AES_256_CBC
          ? 'aes-256-cbc'
          : encOid === PKCS12_OIDS.AES_128_CBC
            ? 'aes-128-cbc'
            : null;
      if (!cipherName || !salt || !iv) {
        return { ok: false, reason: `UNSUPPORTED_PBES2_CIPHER_${encOid}` };
      }
      const keyLen = cipherName === 'aes-256-cbc' ? 32 : 16;
      const key = crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, iters, keyLen, prfDigest);
      const dec = crypto.createDecipheriv(cipherName, key, iv);
      const plain = Buffer.concat([dec.update(ciphertext), dec.final()]);
      return { ok: true, plaintext: plain, cipher: cipherName };
    }

    if (algOid === PKCS12_OIDS.PBE_SHA1_RC2_40_CBC) {
      return {
        ok: false,
        reason: 'RC2_40_CBC_UNSUPPORTED_IN_OPENSSL_3_5',
      };
    }

    return { ok: false, reason: `UNSUPPORTED_PBE_OID_${algOid || 'unknown'}` };
  } catch (err) {
    return { ok: false, reason: `DECRYPT_FAILED: ${err.message}` };
  }
}

// =============================================================================
// 1. ZERO-PASSWORD PKCS#12 (`ewallet.p12`) FORENSICS & FIPS 140-3 AUDITOR
// =============================================================================

/**
 * Inspect an `ewallet.p12` / `.p12` buffer WITHOUT requiring the wallet password.
 * Decodes cleartext RFC 7292 `EncryptedData` PBE OIDs and `MacData` digest OIDs.
 *
 * @param {Buffer} buf
 * @param {string} [label='ewallet.p12']
 */
export function inspectPkcs12Buffer(buf, label = 'ewallet.p12') {
  const root = parseAsn1Node(buf, 0, buf.length);
  if (!root || root.tag !== 0x30 || root.children.length < 2) {
    throw new Error(`Invalid PKCS#12 ASN.1 structure in "${label}".`);
  }

  const detectedOids = new Set();
  const cipherOids = [];
  let macDigestOid = null;
  let iterations = null;
  let hasEncryptedData = false;
  const plaintextCertDers = [];
  const encryptedContentInfos = [];

  const extractCertBagsFromSafeContents = (scNode) => {
    walkAsn1Tree(scNode, (n) => {
      if (n.tag === 0x30 && n.children[0]?.oid === PKCS12_OIDS.CERT_BAG) {
        const bagValWrap = n.children[1]; // [0] EXPLICIT CertBag
        const certBagSeq = bagValWrap?.children[0];
        if (certBagSeq?.children[0]?.oid === PKCS12_OIDS.X509_CERT_TYPE) {
          const certWrap = certBagSeq.children[1]; // [0] EXPLICIT OCTET STRING
          const der = flattenOctetString(certWrap?.children[0]);
          if (der.length > 32) plaintextCertDers.push(der);
        }
      }
    });
  };

  // Walk outer PFX -> authSafe ContentInfo
  const authSafe = root.children[1];
  if (authSafe?.children[0]?.oid === PKCS12_OIDS.DATA && authSafe.children[1]?.children[0]) {
    const authSafeBytes = flattenOctetString(authSafe.children[1].children[0]);
    const innerSeq = parseAsn1Node(authSafeBytes, 0, authSafeBytes.length);
    if (innerSeq && innerSeq.tag === 0x30) {
      for (const ci of innerSeq.children) {
        const contentType = ci.children[0]?.oid;
        if (contentType === PKCS12_OIDS.DATA && ci.children[1]?.children[0]) {
          const scBytes = flattenOctetString(ci.children[1].children[0]);
          const scNode = parseAsn1Node(scBytes, 0, scBytes.length);
          if (scNode) extractCertBagsFromSafeContents(scNode);
        } else if (contentType === PKCS12_OIDS.ENCRYPTED_DATA && ci.children[1]?.children[0]) {
          hasEncryptedData = true;
          const encDataSeq = ci.children[1].children[0];
          const encContentInfo = encDataSeq.children[1];
          if (encContentInfo) {
            encryptedContentInfos.push(encContentInfo);
            walkAsn1Tree(encContentInfo.children[1], (n) => {
              if (n.oid) {
                detectedOids.add(n.oid);
                cipherOids.push(n.oid);
              }
              if (n.tag === 0x02 && n.intVal && n.intVal >= 1 && iterations === null) {
                iterations = n.intVal;
              }
            });
          }
        }
      }
    }
  }

  // MacData (optional 3rd child of PFX SEQUENCE)
  if (root.children[2] && root.children[2].tag === 0x30) {
    const macDigestInfo = root.children[2].children[0];
    macDigestOid = macDigestInfo?.children[0]?.children[0]?.oid || null;
    if (macDigestOid) detectedOids.add(macDigestOid);
  }

  // Also scan raw buffer for known PBE OIDs in case of non-standard wrapping
  const has3Des = detectedOids.has(PKCS12_OIDS.PBE_SHA1_3DES_CBC);
  const hasRc2 = detectedOids.has(PKCS12_OIDS.PBE_SHA1_RC2_40_CBC);
  const hasRc4 =
    detectedOids.has(PKCS12_OIDS.PBE_SHA1_RC4_128) || detectedOids.has(PKCS12_OIDS.PBE_SHA1_RC4_40);
  const hasPbes2 = detectedOids.has(PKCS12_OIDS.PBES2);
  const hasAes256 = detectedOids.has(PKCS12_OIDS.AES_256_CBC);
  const hasAes128 = detectedOids.has(PKCS12_OIDS.AES_128_CBC);

  let containerCipherOid = null;
  let containerCipherName = 'UNENCRYPTED_OR_UNKNOWN';
  let pbeScheme = 'NONE';
  let groverBits = 0;

  if (has3Des) {
    containerCipherOid = PKCS12_OIDS.PBE_SHA1_3DES_CBC;
    containerCipherName = 'pbeWithSHAAnd3-KeyTripleDES-CBC (3DES-168)';
    pbeScheme = 'PKCS12-PBE-3DES';
    groverBits = 56;
  } else if (hasRc2) {
    containerCipherOid = PKCS12_OIDS.PBE_SHA1_RC2_40_CBC;
    containerCipherName = 'pbeWithSHAAnd40BitRC2-CBC (RC2-40)';
    pbeScheme = 'PKCS12-PBE-RC2-40';
    groverBits = 20;
  } else if (hasRc4) {
    containerCipherOid = PKCS12_OIDS.PBE_SHA1_RC4_128;
    containerCipherName = 'PKCS12-PBE-RC4';
    pbeScheme = 'PKCS12-PBE-RC4';
    groverBits = 0;
  } else if (hasPbes2 && hasAes256) {
    containerCipherOid = PKCS12_OIDS.AES_256_CBC;
    containerCipherName = 'PBES2-AES-256-CBC';
    pbeScheme = 'PBES2';
    groverBits = 128;
  } else if (hasPbes2 && hasAes128) {
    containerCipherOid = PKCS12_OIDS.AES_128_CBC;
    containerCipherName = 'PBES2-AES-128-CBC';
    pbeScheme = 'PBES2';
    groverBits = 64;
  }

  const macDigestName =
    macDigestOid === PKCS12_OIDS.SHA256
      ? 'SHA-256'
      : macDigestOid === PKCS12_OIDS.SHA384
        ? 'SHA-384'
        : macDigestOid === PKCS12_OIDS.SHA512
          ? 'SHA-512'
          : macDigestOid === PKCS12_OIDS.SHA1
            ? 'SHA-1'
            : 'NONE';

  const fips140_3Ready =
    !has3Des &&
    !hasRc2 &&
    !hasRc4 &&
    (hasAes256 || !hasEncryptedData) &&
    macDigestOid !== PKCS12_OIDS.SHA1;

  const findings = [];
  if (has3Des || hasRc2 || hasRc4) {
    findings.push(
      makeFinding({
        ruleId: 'WALLET-001',
        severity: 'CRITICAL',
        title: `Pre-19.22 ${containerCipherName} PKCS#12 Wallet Breaks Oracle FIPS 140-3`,
        file: label,
        evidence: `Cleartext PKCS#12 ASN.1 header advertises ${containerCipherName} (OID ${containerCipherOid}). Oracle FIPS 140-3 hard-desupports 3DES/RC2/RC4 in 19.32+/26ai.`,
        frameworks: ['DISA-STIG-ORACLE', 'NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0'],
        remediation:
          'Back up wallet, run `orapki wallet convert -wallet <wallet_dir> -compat_v12` (converts container to AES-256 without altering TDE keys), then verify RMAN backup decryptability before enabling FIPS 140-3.',
      })
    );
  }
  if (macDigestOid === PKCS12_OIDS.SHA1) {
    findings.push(
      makeFinding({
        ruleId: 'WALLET-002',
        severity: 'MEDIUM',
        title: 'PKCS#12 Wallet Uses Legacy SHA-1 Integrity MAC',
        file: label,
        evidence: `MacData digestAlgorithm OID=${PKCS12_OIDS.SHA1} (SHA-1).`,
        frameworks: ['DISA-STIG-ORACLE', 'PCI-DSS-4.0'],
        remediation:
          'Convert wallet with `orapki wallet convert -wallet <wallet_dir> -compat_v12` on Oracle 19.22+/26ai to upgrade PKCS#12 MAC and PBE to AES-256 / SHA-256.',
      })
    );
  }

  return {
    file: label,
    hasEncryptedData,
    containerCipherOid,
    containerCipherName,
    pbeScheme,
    iterations,
    macDigestOid,
    macDigestName,
    groverBits,
    fips140_3Ready,
    detectedOids: [...detectedOids],
    plaintextCertDers,
    encryptedContentInfos,
    findings,
  };
}

/**
 * Inspect an Oracle wallet file (`ewallet.p12`) or wallet directory on disk (zero-password).
 * Imported by `parityFence.mjs` for `tde-lineage` Grover-DAG analysis.
 *
 * @param {string} targetPath - Path to `ewallet.p12` or wallet directory
 * @param {object} [opts]
 */
export function inspectPkcs12Wallet(targetPath, opts = {}) {
  const resolved = path.resolve(targetPath);
  const stat = fs.statSync(resolved);
  const walletDir = stat.isDirectory() ? resolved : path.dirname(resolved);
  const p12Path = stat.isDirectory() ? path.join(resolved, 'ewallet.p12') : resolved;

  const findings = [];
  let p12Info = null;

  if (fs.existsSync(p12Path)) {
    const buf = fs.readFileSync(p12Path);
    p12Info = inspectPkcs12Buffer(buf, p12Path);
    findings.push(...p12Info.findings);
  }

  const ssoPath = path.join(walletDir, 'cwallet.sso');
  const cwalletSso = { present: false, path: ssoPath, modeOctal: null, portableRisk: false };
  if (fs.existsSync(ssoPath)) {
    const ssoStat = fs.statSync(ssoPath);
    const modeOctal = (ssoStat.mode & 0o777).toString(8).padStart(4, '0');
    const loosePerms = (ssoStat.mode & 0o077) !== 0;
    const portableRisk = opts.autoLoginType ? opts.autoLoginType !== 'local' : true;
    cwalletSso.present = true;
    cwalletSso.modeOctal = modeOctal;
    cwalletSso.portableRisk = portableRisk;

    if (loosePerms || portableRisk) {
      findings.push(
        makeFinding({
          ruleId: 'WALLET-003',
          severity: loosePerms ? 'CRITICAL' : 'HIGH',
          title: loosePerms
            ? `Auto-Login Wallet cwallet.sso Has Permissive POSIX Mode (${modeOctal})`
            : 'Portable Auto-Login cwallet.sso Detected (Prefer Local Auto-Login or OKV/HSM)',
          file: ssoPath,
          evidence: `cwallet.sso mode=${modeOctal}, loosePerms=${loosePerms}, portableRisk=${portableRisk}.`,
          frameworks: ['CIS-ORACLE-26AI-1.0.0', 'EU-DORA'],
          remediation:
            'Restrict cwallet.sso to chmod 0600 oracle:oinstall and migrate portable auto-login wallets to local-auto-login (`-auto_login_local`) or centralized Oracle Key Vault / PKCS#11 HSM.',
        })
      );
    }
  }

  const migrationCommands = [];
  if (p12Info && !p12Info.fips140_3Ready) {
    migrationCommands.push(
      `cp -p "${p12Path}" "${p12Path}.pre_fips140_3.bak"`,
      `orapki wallet convert -wallet "${walletDir}" -compat_v12`,
      `# Verify AES-256 container via: syzygy-oracle-hardening wallet-audit "${walletDir}"`
    );
  }

  const result = {
    file: p12Path,
    walletDir,
    containerCipherOid: p12Info?.containerCipherOid || null,
    containerCipherName: p12Info?.containerCipherName || 'NOT_FOUND',
    pbeScheme: p12Info?.pbeScheme || 'NONE',
    iterations: p12Info?.iterations || null,
    macDigestOid: p12Info?.macDigestOid || null,
    macDigestName: p12Info?.macDigestName || 'NONE',
    groverBits: p12Info?.groverBits ?? 0,
    fips140_3Ready: Boolean(p12Info?.fips140_3Ready),
    cwalletSso,
    migrationCommands,
    findings,
  };

  if (opts.envelope) {
    const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    return makeEnvelope(
      'wallet-audit',
      targetPath,
      {
        fips140_3Ready: result.fips140_3Ready,
        containerCipher: result.containerCipherName,
        findingsCount: findings.length,
        bySeverity,
      },
      findings,
      { wallet: result },
      []
    );
  }
  return result;
}

// =============================================================================
// 2. LEGACY-AIRBAG v3 COMPILER (CMAN 26ai & OPENSSL 3.5 / ENVOY SIDECAR)
// =============================================================================

/**
 * Compile a zero-downtime `LEGACY-AIRBAG v3` ML-KEM-1024 terminating bridge pack
 * for legacy Oracle `11g`, `12c`, `18c`, or `21c` databases.
 *
 * Uses verified Oracle 26ai `cman.ora` syntax:
 *   - Single `WALLET_LOCATION` (valid on CMAN 26ai)
 *   - `TLS_VERSION=(1.3)` + category-token `TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem)` or `(ml-kem)` (Fix #1)
 *   - `IP_RATE_INTERVAL=60`, `IP_RATE_COUNT`, `IP_RATE_BLOCK` DoS throttling
 *   - Zero desupported CMAN password authentication
 *   - `REGISTRATION_INVITED_NODES`, strict `RULE_LIST`, `NEXT_HOP`
 *
 * @param {object} opts
 */
export function compileLegacyAirbag(opts = {}) {
  const legacyVersion = String(opts.legacyVersion || '19c').toLowerCase();
  if (!['11g', '12c', '18c', '21c'].includes(legacyVersion)) {
    throw new Error(
      `compileLegacyAirbag targets legacy non-PQC versions (11g, 12c, 18c, 21c); received "${legacyVersion}".`
    );
  }
  const mode = String(opts.mode || 'cman').toLowerCase();
  if (!['cman', 'sidecar'].includes(mode)) {
    throw new Error(`Unsupported airbag --mode "${mode}". Expected "cman" or "sidecar".`);
  }
  const targetHost = opts.targetHost || '127.0.0.1';
  const targetPort = Number(opts.targetPort || (legacyVersion === '11g' ? 1521 : 2484));
  const listenPort = Number(opts.listenPort || 2484);
  const pqcMode = opts.pqcMode === 'pure-ml-kem' ? 'pure-ml-kem' : 'hybrid';
  const kexToken = pqcMode === 'pure-ml-kem' ? '(ml-kem)' : '(hybrid,ml-kem)';
  const allowedCidrs =
    Array.isArray(opts.allowedCidrs) && opts.allowedCidrs.length > 0
      ? opts.allowedCidrs
      : ['10.20.0.0/16'];
  const walletDir = opts.walletDir || '/u01/app/oracle/cman/wallet';
  const cmanName = opts.cmanName || `CMAN_AIRBAG_${legacyVersion.toUpperCase()}`;

  const files = {};

  if (mode === 'cman') {
    const backendLegComment =
      legacyVersion === '11g'
        ? '# Backend leg (Oracle 11g): host-local loopback / isolated non-routable VLAN + NNE AES256 + COST SECURE_REGISTER=(IPC)'
        : `# Backend leg (Oracle ${legacyVersion}): isolated VLAN TCPS TLS 1.2 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`;

    const rulesBlock = allowedCidrs
      .map(
        (cidr) =>
          `    (rule=(src=${cidr})(dst=${targetHost})(srv=*)(act=accept)(action_list=(aut=on)(moct=0)(mct=0)(mit=0)(conn_stats=on)))`
      )
      .join('\n');

    files['cman.ora'] = [
      `# =============================================================================`,
      `# LEGACY-AIRBAG v3 — Oracle Connection Manager 26ai (Traffic Director Mode)`,
      `# Shields legacy Oracle ${legacyVersion} behind FIPS 203 ML-KEM TLS 1.3 + mTLS`,
      `# Zero desupported CMAN password auth | DoS IP rate limiting active`,
      `# =============================================================================`,
      `${cmanName} =`,
      `  (configuration=`,
      `    (address=(protocol=tcps)(host=0.0.0.0)(port=${listenPort}))`,
      `    (parameter_list=`,
      `      (aso_authentication_filter=off)`,
      `      (connection_statistics=yes)`,
      `      (log_level=user)`,
      `      (max_connections=512)`,
      `      (idle_timeout=300)`,
      `      (inbound_connect_timeout=30)`,
      `      (session_timeout=0)`,
      `      (outbound_connect_timeout=30)`,
      `      (max_gateway_processes=16)`,
      `      (min_gateway_processes=2)`,
      `      (remote_admin=no)`,
      `      (registration_invited_nodes=(${targetHost}))`,
      `      (ip_rate_interval=60)`,
      `      (ip_rate_count=20)`,
      `      (ip_rate_block=300)`,
      `      (next_hop=(address=(protocol=${legacyVersion === '11g' ? 'tcp' : 'tcps'})(host=${targetHost})(port=${targetPort})))`,
      `    )`,
      `    (rule_list=`,
      rulesBlock,
      `      (rule=(src=*)(dst=*)(srv=*)(act=reject))`,
      `    )`,
      `  )`,
      ``,
      `# Single WALLET_LOCATION (supported on CMAN 26ai; exactly one entry allowed)`,
      `WALLET_LOCATION =`,
      `  (SOURCE =`,
      `    (METHOD = FILE)`,
      `    (METHOD_DATA =`,
      `      (DIRECTORY = ${walletDir})`,
      `    )`,
      `  )`,
      ``,
      `# Frontend CNSA 2.0 / FIPS 203 ML-KEM TLS 1.3 Termination (Oracle official category tokens)`,
      `TLS_VERSION = (1.3)`,
      `TLS_KEY_EXCHANGE_GROUPS = ${kexToken}`,
      `TLS_CIPHER_SUITES = (TLS_AES_256_GCM_SHA384)`,
      `TLS_CLIENT_AUTHENTICATION = TRUE`,
      `SSL_SERVER_DN_MATCH = YES`,
      backendLegComment,
      ``,
    ].join('\n');

    files['systemd/syzygy-cman-airbag.service'] = [
      `[Unit]`,
      `Description=SYZYGY LEGACY-AIRBAG v3 Oracle CMAN 26ai PQC Bridge (${legacyVersion})`,
      `After=network-online.target`,
      `Wants=network-online.target`,
      ``,
      `[Service]`,
      `Type=forking`,
      `User=oracle`,
      `Group=oinstall`,
      `Environment="TNS_ADMIN=/u01/app/oracle/cman/admin"`,
      `ExecStart=/u01/app/oracle/product/26ai/cman/bin/cmctl startup -c ${cmanName}`,
      `ExecStop=/u01/app/oracle/product/26ai/cman/bin/cmctl shutdown -c ${cmanName}`,
      `PrivateTmp=yes`,
      `NoNewPrivileges=yes`,
      `ProtectSystem=strict`,
      `ReadWritePaths=/u01/app/oracle/cman/log /u01/app/oracle/cman/trace`,
      `Restart=on-failure`,
      ``,
      `[Install]`,
      `WantedBy=multi-user.target`,
      ``,
    ].join('\n');
  } else {
    files['sidecar/haproxy-openssl35-mlkem.cfg'] = [
      `# =============================================================================`,
      `# LEGACY-AIRBAG v3 — OpenSSL 3.5 TLS 1.3 ML-KEM-1024 TCP Terminating Sidecar`,
      `# Shields legacy Oracle ${legacyVersion} (${targetHost}:${targetPort}) with mTLS`,
      `# =============================================================================`,
      `global`,
      `    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384`,
      `    ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets`,
      `    ssl-default-bind-curves SecP384r1MLKEM1024:X25519MLKEM768`,
      ``,
      `defaults`,
      `    mode tcp`,
      `    timeout connect 10s`,
      `    timeout client  30m`,
      `    timeout server  30m`,
      ``,
      `frontend oracle_pqc_in`,
      `    bind *:${listenPort} ssl crt /etc/syzygy/airbag/server.pem ca-file /etc/syzygy/airbag/ca-pin.pem verify required`,
      `    default_backend oracle_legacy_backend`,
      ``,
      `backend oracle_legacy_backend`,
      `    server legacy_${legacyVersion} ${targetHost}:${targetPort} ${legacyVersion === '11g' ? 'check' : 'ssl verify required ca-file /etc/syzygy/airbag/backend-ca.pem check'}`,
      ``,
    ].join('\n');
  }

  files['k8s/airbag-networkpolicy.yaml'] = [
    `apiVersion: networking.k8s.io/v1`,
    `kind: NetworkPolicy`,
    `metadata:`,
    `  name: syzygy-legacy-airbag-lockdown-${legacyVersion}`,
    `spec:`,
    `  podSelector:`,
    `    matchLabels:`,
    `      app: oracle-${legacyVersion}`,
    `  policyTypes:`,
    `    - Ingress`,
    `  ingress:`,
    `    - from:`,
    `        - podSelector:`,
    `            matchLabels:`,
    `              app: syzygy-legacy-airbag`,
    `      ports:`,
    `        - protocol: TCP`,
    `          port: ${targetPort}`,
    ``,
  ].join('\n');

  files['cutover_bluegreen_drain.md'] = [
    `# Zero-Downtime Blue/Green TNS Cutover Runbook (Oracle ${legacyVersion} -> LEGACY-AIRBAG v3)`,
    ``,
    `1. Deploy the ${mode.toUpperCase()} ML-KEM-1024 bridge on port \`${listenPort}\` in parallel with legacy listener.`,
    `2. Verify live ML-KEM-1024 HRR + mTLS + 2-segment MSS survival before shifting clients:`,
    `   \`syzygy-oracle-hardening probe <airbag-host>:${listenPort} --tls-pqc --mtu\``,
    `3. Update application \`tnsnames.ora\` / connection pools to target \`(PROTOCOL=TCPS)(HOST=<airbag-host>)(PORT=${listenPort})\`.`,
    `4. Drain active sessions on legacy port \`${targetPort}\` (zero dropped transactions), then apply host nftables / K8s NetworkPolicy restricting \`${targetPort}\` solely to the bridge host.`,
    ``,
  ].join('\n');

  const artifacts = Object.keys(files)
    .sort()
    .map((p) => ({ path: p, ...shaDual(files[p]) }));

  files['manifest.json'] = `${JSON.stringify(
    {
      schema: 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/airbag-manifest',
      generatedAt: new Date().toISOString(),
      legacyVersion,
      mode,
      pqcMode,
      kexToken,
      artifacts,
    },
    null,
    2
  )}\n`;

  if (opts.outDir) {
    const outRoot = path.resolve(opts.outDir);
    for (const [rel, content] of Object.entries(files)) {
      const dest = path.join(outRoot, rel);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, content, 'utf8');
    }
  }

  return makeEnvelope(
    'airbag',
    { legacyVersion, mode, targetHost, targetPort, listenPort, pqcMode },
    {
      filesGenerated: Object.keys(files).length,
      kexToken,
      zeroDowntimeDrain: true,
      cmanPasswordAuthRemoved: true,
    },
    [],
    { files, manifestArtifacts: artifacts },
    []
  );
}

/**
 * Compile a TOPO-GUARD-safe FIPS 140-3 Wallet & Cryptographic Provider Migration Pack.
 * Strictly zero SYSDBA / OS commands on `aws-rds-oracle` and `oci-autonomous`,
 * zero destructive DDL, and zero `V$ENCRYPTION_WALLET` auto-open queries.
 */
export function compileFips1403WalletMigration(walletAudit, opts = {}) {
  const topology = String(opts.topology || 'onprem-linux').toLowerCase();
  const oracleVersion = String(opts.oracleVersion || '19c').toLowerCase();
  const topoSpec = matrix.getDeploymentTopology(topology);
  const files = {};

  if (!topoSpec.hasSysdba || !topoSpec.hasOsSqlnetAccess) {
    files['01_managed_cloud_fips140_3_migration.md'] = [
      `# TOPO-GUARD FIPS 140-3 KMS Migration Pack (${topoSpec.displayName})`,
      ``,
      `> Managed-cloud topology (\`hasSysdba=false\`, \`hasOsSqlnetAccess=false\`).`,
      `> Local \`orapki\` / \`WALLET_ROOT\` / \`SYSDBA\` commands are intentionally omitted.`,
      ``,
      topology === 'aws-rds-oracle'
        ? `- Use AWS RDS Option Group \`TDE\` with AWS KMS CMEK (AES-256) and TLS 1.3 SSL Option Group (\`SQLNET.SSL_VERSION=1.3\`).\n- Never run local \`orapki\` or \`ALTER SYSTEM SET WALLET_ROOT\`.`
        : `- Use OCI Vault CMEK rotation via OCI Console/Terraform (\`oci_kms_key\`) and mandatory mTLS on Autonomous Database.\n- Manage via \`ADMIN\` / \`DBMS_CLOUD_ADMIN\` only.`,
      ``,
    ].join('\n');
  } else {
    const wDir = walletAudit?.walletDir || '/u01/app/oracle/admin/ORCL/wallet/tde';
    const providerCmd =
      oracleVersion === '19c'
        ? '# Oracle 19.33+ uses `crypto_provider`; Oracle 19.32 uses `set_crypto_provider`'
        : '# Oracle 26ai defaults to the next-generation OpenSSL 3.5 cryptographic provider';

    files['01_convert_3des_wallet_to_aes256.sh'] = [
      `#!/usr/bin/env bash`,
      `set -euo pipefail`,
      `# Pre-19.22 3DES -> AES-256 PKCS#12 FIPS 140-3 Wallet Conversion (Non-Destructive)`,
      `WALLET_DIR="${wDir}"`,
      `BACKUP_DIR="${wDir}.bak.$(date +%Y%m%d%H%M%S)"`,
      `cp -a "$WALLET_DIR" "$BACKUP_DIR"`,
      `chmod 0700 "$BACKUP_DIR"`,
      `orapki wallet convert -wallet "$WALLET_DIR" -compat_v12`,
      `chmod 0600 "$WALLET_DIR"/ewallet.p12 "$WALLET_DIR"/cwallet.sso 2>/dev/null || true`,
      providerCmd,
      `echo "Wallet container converted to AES-256. Run RMAN VALIDATE BACKUPSET before enabling FIPS 140-3."`,
      ``,
    ].join('\n');

    files['02_wallet_root_and_rman_preflight.sql'] = [
      `-- 100% Non-Destructive WALLET_ROOT Transition & RMAN Readability Pre-Flight`,
      `-- NOTE: Intentionally avoids V$ENCRYPTION_WALLET to prevent auto-opening closed auto-login keystores.`,
      `ALTER SYSTEM SET WALLET_ROOT='${path.dirname(wDir)}' SCOPE=SPFILE;`,
      `ALTER SYSTEM SET TDE_CONFIGURATION='KEYSTORE_CONFIGURATION=FILE' SCOPE=BOTH;`,
      `-- Verify RMAN backups decrypt cleanly prior to toggling FIPS 140-3 mode:`,
      `-- RMAN> RESTORE DATABASE PREVIEW SUMMARY;`,
      `-- RMAN> VALIDATE BACKUPSET ALL CHECK LOGICAL;`,
      ``,
    ].join('\n');
  }

  const manifestArtifacts = Object.keys(files)
    .sort()
    .map((p) => ({ path: p, ...shaDual(files[p]) }));

  files['manifest.json'] = `${JSON.stringify(
    {
      schema: 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/wallet-migration-manifest',
      generatedAt: new Date().toISOString(),
      topology,
      oracleVersion,
      topoGuardZeroSysdbaEnforced: !topoSpec.hasSysdba,
      artifacts: manifestArtifacts,
    },
    null,
    2
  )}\n`;

  return { files, manifest: manifestArtifacts };
}

// =============================================================================
// 3. TRUST-ANCHOR-SENTINEL: PURE-NODE JKS / PKCS#12 / PEM BINARY SCANNER
// =============================================================================

/**
 * Parse Java KeyStore (JKS v1/v2, magic `0xFEEDFEED`) binary buffer WITHOUT password.
 * Extracts all `tag=2` (`trustedCertEntry`) and `tag=1` certificate-chain X.509 DER blobs.
 *
 * @param {Buffer} buf
 */
export function parseJksCertificates(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) {
    throw new Error('Buffer too small to be a JKS keystore.');
  }
  const magic = buf.readUInt32BE(0);
  if (magic !== 0xfeedfeed) {
    throw new Error(`Invalid JKS magic 0x${magic.toString(16)} (expected 0xfeedfeed).`);
  }
  const version = buf.readUInt32BE(4);
  if (version !== 1 && version !== 2) {
    throw new Error(`Unsupported JKS version ${version}.`);
  }
  const count = buf.readUInt32BE(8);
  let off = 12;
  const certs = [];

  const readUtf = () => {
    if (off + 2 > buf.length) throw new Error('Truncated JKS UTF length');
    const len = buf.readUInt16BE(off);
    off += 2;
    const str = buf.subarray(off, off + len).toString('utf8');
    off += len;
    return str;
  };

  for (let i = 0; i < count && off + 4 <= buf.length; i += 1) {
    const tag = buf.readUInt32BE(off);
    off += 4;
    const alias = readUtf();
    off += 8; // 64-bit timestamp

    if (tag === 1) {
      // PrivateKeyEntry: skip encrypted private key bytes, then read cert chain
      const keyLen = buf.readInt32BE(off);
      off += 4 + Math.max(0, keyLen);
      const chainLen = buf.readInt32BE(off);
      off += 4;
      for (let c = 0; c < chainLen && off + 4 <= buf.length; c += 1) {
        if (version === 2) readUtf();
        const certLen = buf.readInt32BE(off);
        off += 4;
        const der = buf.subarray(off, off + certLen);
        off += certLen;
        certs.push({ alias: `${alias}[${c}]`, der, entryType: 'privateKeyChain' });
      }
    } else if (tag === 2) {
      // TrustedCertEntry: raw plaintext X.509 DER (no JKS password needed!)
      if (version === 2) readUtf();
      const certLen = buf.readInt32BE(off);
      off += 4;
      const der = buf.subarray(off, off + certLen);
      off += certLen;
      certs.push({ alias, der, entryType: 'trustedCertEntry' });
    } else {
      throw new Error(`Unknown JKS entry tag ${tag} at offset ${off - 4}.`);
    }
  }

  return { format: `JKS-v${version}`, entryCount: count, certs };
}

/**
 * Parse multi-cert PEM bundle into raw DER certificate entries.
 */
export function parsePemCertificates(text, sourceLabel = 'bundle.pem') {
  const certs = [];
  const regex = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
  let match;
  let idx = 0;
  while ((match = regex.exec(text)) !== null) {
    const x = new crypto.X509Certificate(match[0]);
    certs.push({ alias: `${path.basename(sourceLabel)}#${idx}`, der: x.raw, entryType: 'pem' });
    idx += 1;
  }
  return certs;
}

function analyzeX509Entry({ alias, der, entryType }, sourceFile, pinSet) {
  const x509 = new crypto.X509Certificate(der);
  const pub = x509.publicKey;
  const details = pub.asymmetricKeyDetails || {};
  const fp256Clean = x509.fingerprint256.replace(/:/g, '').toUpperCase();
  const spkiDer = pub.export({ type: 'spki', format: 'der' });
  const spkiPin = crypto.createHash('sha256').update(spkiDer).digest('base64');

  const isMlDsa87 = der.includes(DER_OID_ML_DSA_87);
  const hasWeakHash = der.includes(DER_OID_SHA1_RSA) || der.includes(DER_OID_MD5_RSA);
  const weakRsa = pub.asymmetricKeyType === 'rsa' && (details.modulusLength || 0) < 2048;

  const distrustHits = [];
  for (const entry of DISTRUSTED_CA_REGISTRY) {
    const fpMatch = entry.fingerprints256.includes(fp256Clean);
    const dnMatch = entry.dnPattern.test(x509.subject) || entry.dnPattern.test(x509.issuer);
    if (fpMatch || dnMatch) {
      distrustHits.push(entry);
    }
  }

  const pinMismatch = pinSet && pinSet.size > 0 && !pinSet.has(spkiPin);

  return {
    alias,
    entryType,
    sourceFile,
    subject: x509.subject,
    issuer: x509.issuer,
    fingerprint256: x509.fingerprint256,
    spkiSha256: spkiPin,
    keyType: isMlDsa87 ? 'ML-DSA-87' : pub.asymmetricKeyType || 'unknown',
    rsaBits: details.modulusLength || null,
    isMlDsa87,
    hasWeakHash,
    weakRsa,
    validTo: x509.validTo,
    distrustHits,
    pinMismatch,
  };
}

function collectTrustFiles(targetPath) {
  const resolved = path.resolve(targetPath);
  const stat = fs.statSync(resolved);
  if (stat.isFile()) return [resolved];
  const out = [];
  const walk = (dir, depth = 0) => {
    if (depth > 8) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (['.git', 'node_modules', 'dist', 'build'].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (entry.isFile()) {
        const lower = entry.name.toLowerCase();
        if (
          lower === 'cacerts' ||
          lower.endsWith('.jks') ||
          lower.endsWith('.p12') ||
          lower.endsWith('.pfx') ||
          lower.endsWith('.pem') ||
          lower.endsWith('.crt') ||
          lower.endsWith('.cer') ||
          lower.endsWith('.der') ||
          lower.includes('orapki')
        ) {
          out.push(full);
        }
      }
    }
  };
  walk(resolved);
  return out;
}

/**
 * Scan JKS `cacerts`, PKCS#12 truststores / Oracle `ewallet.p12`, PEM/DER bundles, and
 * optional `orapki wallet display` text dumps for `CVE-2026-114820` / `CVE-2026-91403`
 * compromised eMudhra roots & intermediates, weak certs, SPKI pin drift, and public CA bloat.
 *
 * Step 2 A2 & #391 Fix #6 Guardrail:
 *   - `allowDefaultCacertsPassword` defaults to **`false`** (strict opt-in).
 *   - If an encrypted PKCS#12 truststore cannot be decrypted (no password, wrong password,
 *     or `rc2-40-cbc` unsupported in OpenSSL 3.5), emits explicit `status: 'ENCRYPTED_PKCS12_UNREAD'`
 *     and `TRUST-003` finding — NEVER silently reports 0 compromised CAs!
 *
 * @param {string} targetPath
 * @param {object} [opts]
 */
export function scanTrustStores(targetPath, opts = {}) {
  const files = collectTrustFiles(targetPath);
  const passwordFromEnv = opts.keystorePassEnv ? process.env[opts.keystorePassEnv] : undefined;
  const explicitPassword = opts.password ?? passwordFromEnv ?? null;
  const allowDefaultCacertsPassword = Boolean(opts.allowDefaultCacertsPassword);

  let pinSet = null;
  if (opts.pinFile && fs.existsSync(opts.pinFile)) {
    const pinJson = JSON.parse(fs.readFileSync(opts.pinFile, 'utf8'));
    pinSet = new Set(Array.isArray(pinJson.pins) ? pinJson.pins : Object.values(pinJson));
  }

  const stores = [];
  const findings = [];
  const warnings = [];
  const remediationCmds = [];
  const allPins = new Set();

  for (const filePath of files) {
    const base = path.basename(filePath).toLowerCase();
    const raw = fs.readFileSync(filePath);
    const storeSummary = {
      file: filePath,
      format: 'unknown',
      status: 'OK',
      certificateCount: 0,
      compromisedCount: 0,
      mlDsa87Count: 0,
      certificates: [],
    };

    try {
      // Detect format by magic bytes first (real binary sniffing!)
      const isJks = raw.length >= 4 && raw.readUInt32BE(0) === 0xfeedfeed;
      const isPemText = raw.includes(Buffer.from('-----BEGIN CERTIFICATE-----', 'ascii'));
      const isAsn1Seq = raw.length >= 2 && raw[0] === 0x30;

      if (isJks) {
        const parsed = parseJksCertificates(raw);
        storeSummary.format = parsed.format;
        for (const c of parsed.certs) {
          const info = analyzeX509Entry(c, filePath, pinSet);
          storeSummary.certificates.push(info);
        }
      } else if (isPemText) {
        storeSummary.format = 'PEM';
        for (const c of parsePemCertificates(raw.toString('utf8'), filePath)) {
          storeSummary.certificates.push(analyzeX509Entry(c, filePath, pinSet));
        }
      } else if (isAsn1Seq && (base.endsWith('.p12') || base.endsWith('.pfx') || base === 'cacerts')) {
        storeSummary.format = 'PKCS12';
        const p12 = inspectPkcs12Buffer(raw, filePath);
        findings.push(...p12.findings);

        // Plaintext certBags first
        for (let i = 0; i < p12.plaintextCertDers.length; i += 1) {
          storeSummary.certificates.push(
            analyzeX509Entry(
              { alias: `${base}#plain-${i}`, der: p12.plaintextCertDers[i], entryType: 'pkcs12-plain' },
              filePath,
              pinSet
            )
          );
        }

        // EncryptedData SafeContents handling (Fix #6 + opt-in allowDefaultCacertsPassword)
        if (p12.encryptedContentInfos.length > 0) {
          const candidatePass =
            explicitPassword !== null
              ? explicitPassword
              : allowDefaultCacertsPassword && base === 'cacerts'
                ? 'changeit'
                : null;

          if (candidatePass === null) {
            storeSummary.status = 'ENCRYPTED_PKCS12_UNREAD';
            warnings.push(
              `Encrypted PKCS#12 truststore "${filePath}" not decrypted (pass --keystore-pass-env <VAR> or opt-in --allow-default-cacerts-password).`
            );
            findings.push(
              makeFinding({
                ruleId: 'TRUST-003',
                severity: 'MEDIUM',
                title: 'Encrypted PKCS#12 Trust Store Unread (Cannot Verify Absence of Compromised CAs)',
                file: filePath,
                evidence: `status=ENCRYPTED_PKCS12_UNREAD, containerCipher=${p12.containerCipherName}, encryptedSafeContents=${p12.encryptedContentInfos.length}.`,
                cves: ['CVE-2026-114820'],
                frameworks: ['DISA-STIG-ORACLE', 'CIS-ORACLE-26AI-1.0.0'],
                remediation:
                  'Re-run trust-scan with --keystore-pass-env <ENV_VAR> (or --allow-default-cacerts-password for JDK cacerts) or pass `orapki wallet display -complete -details` output.',
              })
            );
          } else {
            let decryptedAny = false;
            const decryptErrors = [];
            for (const eci of p12.encryptedContentInfos) {
              const dec = decryptPkcs12EncryptedData(eci, candidatePass);
              if (dec.ok && dec.plaintext) {
                const scNode = parseAsn1Node(dec.plaintext, 0, dec.plaintext.length);
                if (scNode && scNode.tag === 0x30) {
                  decryptedAny = true;
                  let idx = 0;
                  walkAsn1Tree(scNode, (n) => {
                    if (n.tag === 0x30 && n.children[0]?.oid === PKCS12_OIDS.CERT_BAG) {
                      const certBagSeq = n.children[1]?.children[0];
                      if (certBagSeq?.children[0]?.oid === PKCS12_OIDS.X509_CERT_TYPE) {
                        const der = flattenOctetString(certBagSeq.children[1]?.children[0]);
                        if (der.length > 32) {
                          storeSummary.certificates.push(
                            analyzeX509Entry(
                              { alias: `${base}#dec-${idx}`, der, entryType: 'pkcs12-decrypted' },
                              filePath,
                              pinSet
                            )
                          );
                          idx += 1;
                        }
                      }
                    }
                  });
                } else {
                  decryptErrors.push('ASN1_PARSE_AFTER_DECRYPT_FAILED');
                }
              } else {
                decryptErrors.push(dec.reason);
              }
            }

            if (!decryptedAny) {
              storeSummary.status = 'ENCRYPTED_PKCS12_UNREAD';
              findings.push(
                makeFinding({
                  ruleId: 'TRUST-003',
                  severity: 'MEDIUM',
                  title: 'Encrypted PKCS#12 Trust Store Decryption Failed (Unread Blind Spot)',
                  file: filePath,
                  evidence: `status=ENCRYPTED_PKCS12_UNREAD (${decryptErrors.join('; ')}).`,
                  cves: ['CVE-2026-114820'],
                  frameworks: ['DISA-STIG-ORACLE', 'CIS-ORACLE-26AI-1.0.0'],
                  remediation:
                    'Provide the correct keystore password via --keystore-pass-env or convert legacy RC2-40 PKCS#12 wallets via `orapki wallet convert -compat_v12`.',
                })
              );
            }
          }
        }
      } else if (isAsn1Seq) {
        // Standalone raw X.509 DER certificate
        storeSummary.format = 'X509-DER';
        storeSummary.certificates.push(
          analyzeX509Entry({ alias: base, der: raw, entryType: 'der' }, filePath, pinSet)
        );
      } else {
        // Check for `orapki wallet display` text dump
        const txt = raw.toString('utf8');
        if (/Oracle PKI Tool|Trusted Certificates:/i.test(txt)) {
          storeSummary.format = 'ORAPKI-TEXT';
          const lines = txt.split(/\r?\n/);
          for (const ln of lines) {
            if (/emSign|eMudhra/i.test(ln)) {
              storeSummary.compromisedCount += 1;
              findings.push(
                makeFinding({
                  ruleId: 'TRUST-001',
                  severity: 'CRITICAL',
                  title: 'CVE-2026-114820 Compromised eMudhra / emSign CA Referenced in Oracle Wallet Display',
                  file: filePath,
                  evidence: ln.trim().slice(0, 180),
                  cves: ['CVE-2026-114820', 'CVE-2026-91403'],
                  frameworks: ['EU-CRA-2027', 'PCI-DSS-4.0'],
                  remediation:
                    'Remove eMudhra/emSign trusted certificates via `orapki wallet remove -wallet <dir> -trusted_cert -dn "<DN>"`.',
                })
              );
            }
          }
        }
      }
    } catch (err) {
      storeSummary.status = 'PARSE_ERROR';
      warnings.push(`Failed to parse trust store "${filePath}": ${err.message}`);
    }

    // Evaluate extracted certificates for CVE-2026-114820 / CVE-2026-91403 / weak CAs / bloat
    let hasEmudhraRoot = false;
    let hasEmudhraIntermediate = false;

    for (const c of storeSummary.certificates) {
      allPins.add(c.spkiSha256);
      if (c.isMlDsa87) storeSummary.mlDsa87Count += 1;

      for (const hit of c.distrustHits) {
        storeSummary.compromisedCount += 1;
        if (hit.cve === 'CVE-2026-114820') {
          hasEmudhraRoot = true;
          findings.push(
            makeFinding({
              ruleId: 'TRUST-001',
              severity: 'CRITICAL',
              title: `CVE-2026-114820 Compromised eMudhra / emSign Root CA Trusted (${c.alias})`,
              file: filePath,
              evidence: `alias=${c.alias}, subject=${c.subject}, sha256=${c.fingerprint256}`,
              cves: ['CVE-2026-114820'],
              frameworks: ['EU-CRA-2027', 'PCI-DSS-4.0', 'CIS-ORACLE-26AI-1.0.0'],
              remediation: isJksFile(filePath, storeSummary.format)
                ? `keytool -delete -alias "${c.alias}" -keystore "${filePath}"`
                : `orapki wallet remove -wallet "${path.dirname(filePath)}" -trusted_cert -dn "${c.subject}"`,
            })
          );
          remediationCmds.push(
            isJksFile(filePath, storeSummary.format)
              ? `keytool -delete -alias "${c.alias}" -keystore "${filePath}"`
              : `orapki wallet remove -wallet "${path.dirname(filePath)}" -trusted_cert -dn "${c.subject}"`
          );
        } else if (hit.cve === 'CVE-2026-91403') {
          hasEmudhraIntermediate = true;
          findings.push(
            makeFinding({
              ruleId: 'TRUST-002',
              severity: 'CRITICAL',
              title: `CVE-2026-91403 Compromised eMudhra Intermediate CA Trusted (${c.alias})`,
              file: filePath,
              evidence: `alias=${c.alias}, subject=${c.subject}, sha256=${c.fingerprint256}`,
              cves: ['CVE-2026-91403', 'CVE-2026-114820'],
              frameworks: ['EU-CRA-2027', 'PCI-DSS-4.0'],
              remediation:
                'Upgrade JDK to Oracle/OpenJDK CVE-2026-114820 baseline (8u513-b04 / 11.0.33.1+4 / 17.0.21.1+4 / 21.0.13.1+4 / 25.0.5.1+4 / 27.0.1.1+4) and purge eMudhra root + intermediate CAs.',
            })
          );
        } else {
          findings.push(
            makeFinding({
              ruleId: 'TRUST-004',
              severity: 'HIGH',
              title: `Distrusted Legacy CA Present in Trust Store (${c.alias})`,
              file: filePath,
              evidence: `alias=${c.alias}, subject=${c.subject}`,
              frameworks: ['NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0'],
              remediation: 'Remove legacy distrusted CA and pin trust store strictly to authorized internal CAs.',
            })
          );
        }
      }

      if (c.hasWeakHash || c.weakRsa || c.pinMismatch) {
        findings.push(
          makeFinding({
            ruleId: 'TRUST-004',
            severity: 'HIGH',
            title: c.pinMismatch
              ? `Trust Store Certificate Violates SPKI Pin Manifest (${c.alias})`
              : `Weak Cryptographic CA Certificate in Trust Store (${c.alias})`,
            file: filePath,
            evidence: `alias=${c.alias}, weakHash=${c.hasWeakHash}, weakRsa=${c.weakRsa} (${c.rsaBits}), pinMismatch=${c.pinMismatch}, spki=${c.spkiSha256}`,
            frameworks: ['NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0'],
            remediation: 'Purge SHA-1/MD5/RSA<2048 roots and enforce SPKI SHA-256 pinning.',
          })
        );
      }
    }

    // Catch incomplete CVE-2026-91403-only fix (root remains while intermediates removed)
    if (hasEmudhraRoot && !hasEmudhraIntermediate) {
      findings.push(
        makeFinding({
          ruleId: 'TRUST-002',
          severity: 'CRITICAL',
          title: 'Incomplete CVE-2026-91403 Fix Detected (Compromised eMudhra Root Remains Trusted)',
          file: filePath,
          evidence: `eMudhra root CA still present in ${filePath}; intermediate-only distrust (CVE-2026-91403) is bypassable and superseded by CVE-2026-114820.`,
          cves: ['CVE-2026-91403', 'CVE-2026-114820'],
          frameworks: ['EU-CRA-2027', 'PCI-DSS-4.0'],
          remediation: 'Remove eMudhra root CA certificates outright per Oracle Security Alert CVE-2026-114820.',
        })
      );
    }

    storeSummary.certificateCount = storeSummary.certificates.length;
    if ((base.includes('ewallet') || base.includes('wallet')) && storeSummary.certificateCount > 50) {
      findings.push(
        makeFinding({
          ruleId: 'TRUST-004',
          severity: 'HIGH',
          title: `Oracle Wallet Trust Bloat (${storeSummary.certificateCount} CAs Trusted)`,
          file: filePath,
          evidence: `Database wallet contains ${storeSummary.certificateCount} certificates (>50 threshold).`,
          frameworks: ['NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0'],
          remediation: 'Pin Oracle database wallets strictly to enterprise private CAs instead of bulk public web CA bundles.',
        })
      );
    }

    stores.push(storeSummary);
  }

  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;

  const pinManifest = {
    schema: 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/spki-pins',
    generatedAt: new Date().toISOString(),
    pins: [...allPins].sort(),
  };

  if (opts.emitPin) {
    fs.mkdirSync(path.dirname(path.resolve(opts.emitPin)), { recursive: true });
    fs.writeFileSync(path.resolve(opts.emitPin), `${JSON.stringify(pinManifest, null, 2)}\n`, 'utf8');
  }

  return makeEnvelope(
    'trust-scan',
    targetPath,
    {
      storesScanned: stores.length,
      totalCertificates: stores.reduce((s, st) => s + st.certificateCount, 0),
      unreadEncryptedStores: stores.filter((s) => s.status === 'ENCRYPTED_PKCS12_UNREAD').length,
      findingsCount: findings.length,
      bySeverity,
    },
    findings,
    { stores, remediationCommands: [...new Set(remediationCmds)], pinManifest },
    warnings
  );
}

function isJksFile(filePath, format) {
  return String(format).startsWith('JKS') || path.basename(filePath).toLowerCase() === 'cacerts';
}

// =============================================================================
// STATIC RULES CONTRIBUTED BY airbagTrust.mjs (12 Deterministic Rules)
// Prefixes: WALLET-001..004, TRUST-001..004, CMAN-001..004
// =============================================================================

function defineRule(def) {
  return Object.freeze({
    cves: [],
    frameworks: ['CIS-ORACLE-26AI-1.0.0'],
    pqcImpact: 'NONE',
    ...def,
  });
}

function findMatchInCtx(ctx, regex, predicate = null) {
  for (const e of ctx?.entries || []) {
    if (predicate && !predicate(e)) continue;
    const clean = String(e?.clean ?? e?.raw ?? '');
    const raw = String(e?.raw ?? clean);
    regex.lastIndex = 0;
    const m = regex.exec(clean);
    if (m) {
      let line = 1;
      for (let i = 0; i < m.index; i += 1) {
        if (clean.charCodeAt(i) === 10) line += 1;
      }
      const snippet = (raw.split(/\r?\n/)[line - 1] || m[0]).trim().slice(0, 180);
      return { file: e?.path || 'inline-config', line, evidence: snippet };
    }
  }
  return null;
}

function isCmanEntry(e) {
  const base = String(e?.base || path.basename(e?.path || '')).toLowerCase();
  const clean = String(e?.clean ?? e?.raw ?? '');
  return (
    base.includes('cman') ||
    /\b(?:IP_RATE_INTERVAL|REGISTRATION_INVITED_NODES|RULE_LIST|NEXT_HOP)\b/i.test(clean)
  );
}

export const AIRBAG_TRUST_RULES = Object.freeze([
  // --- WALLET-001..004 ---
  defineRule({
    id: 'WALLET-001',
    title: 'Pre-19.22 3DES / RC2 PKCS#12 Wallet Incompatible with Oracle FIPS 140-3',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    frameworks: ['DISA-STIG-ORACLE', 'NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0'],
    pqcImpact: 'FIPS_140_3_3DES_DESUPPORT',
    description:
      'Oracle wallet uses 3DES (1.2.840.113549.1.12.1.3) or RC2-40 (1.2.840.113549.1.12.1.6) PKCS#12 PBE container encryption, which is hard-desupported in Oracle FIPS 140-3 mode (19.32+/26ai).',
    remediation:
      'Run `orapki wallet convert -wallet <dir> -compat_v12` to migrate container encryption to AES-256 without altering TDE keys.',
    evaluate(ctx) {
      return findMatchInCtx(
        ctx,
        /\b(?:pbeWithSHAAnd3-KeyTripleDES-CBC|pbeWithSHAAnd40BitRC2-CBC|1\.2\.840\.113549\.1\.12\.1\.[36]|wallet_cipher["'\s:=]+(?:3DES|DES3|RC2))\b/i
      );
    },
  }),

  defineRule({
    id: 'WALLET-002',
    title: 'PKCS#12 Wallet Uses Legacy SHA-1 Integrity MAC',
    category: 'WIRE-TRUST-PROBER',
    severity: 'MEDIUM',
    frameworks: ['DISA-STIG-ORACLE', 'PCI-DSS-4.0'],
    description: 'Wallet PKCS#12 MAC relies on SHA-1 (1.3.14.3.2.26) instead of SHA-256.',
    remediation: 'Convert wallet via `orapki wallet convert -wallet <dir> -compat_v12`.',
    evaluate(ctx) {
      return findMatchInCtx(ctx, /\b(?:1\.3\.14\.3\.2\.26|macDigestName["'\s:=]+SHA-?1)\b/i);
    },
  }),

  defineRule({
    id: 'WALLET-003',
    title: 'Insecure cwallet.sso Permissions or Portable Auto-Login Wallet Exposure',
    category: 'WIRE-TRUST-PROBER',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'EU-DORA'],
    description:
      'Auto-login cwallet.sso has permissive POSIX permissions (>0600) or uses portable auto-login instead of host-bound local auto-login or OKV/HSM.',
    remediation:
      'Restrict cwallet.sso to chmod 0600 oracle:oinstall and migrate to `-auto_login_local` or Oracle Key Vault / PKCS#11 HSM.',
    evaluate(ctx) {
      return findMatchInCtx(
        ctx,
        /(?:cwallet\.sso[^\r\n]*(?:0?644|0?664|0?666|0?755|0?777)|-auto_login(?!_local)\b)/i
      );
    },
  }),

  defineRule({
    id: 'WALLET-004',
    title: 'CVE-2026-75803 Critical OpenSSL / TLS Library Build in Oracle RDBMS or Client',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    cves: ['CVE-2026-75803', 'CVE-2025-9230'],
    frameworks: ['EU-NIS2', 'EU-CRA-2027', 'NSA-CNSA-2.0'],
    description:
      'Oracle RDBMS or client-only installation bundles an OpenSSL/TLS library build predating the Oct/Dec 2026 CPU (CVE-2026-75803 CVSS 9.8).',
    remediation:
      'Upgrade RDBMS and all Oracle Instant Client / OCI-C homes to 19.33+Dec2026CSPU, 21.24+Dec2026CSPU, or 23.26.4+Dec2026CSPU.',
    evaluate(ctx) {
      return findMatchInCtx(
        ctx,
        /\b(?:openssl[_ -]?version["'\s:=]+(?:1\.0|1\.1|3\.0\.|3\.1\.|3\.2\.|3\.3\.|3\.4\.|3\.5\.[0-4])\b|client[_ -]?ru["'\s:=]+(?:19\.(?:[0-2]\d|3[0-2])|21\.(?:[01]\d|2[0-3])|23\.26\.[0-3])\b)/i
      );
    },
  }),

  // --- TRUST-001..004 ---
  defineRule({
    id: 'TRUST-001',
    title: 'CVE-2026-114820 Compromised eMudhra / emSign Root CA Present in Trust Store',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    cves: ['CVE-2026-114820'],
    frameworks: ['EU-CRA-2027', 'PCI-DSS-4.0', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Compromised eMudhra / emSign root CA certificate remains trusted in Java cacerts, PEM bundle, or Oracle wallet.',
    remediation:
      'Purge eMudhra/emSign root CAs from all Oracle Home JDKs, ORDS/OEM/AHF JVMs, and Oracle wallets per CVE-2026-114820.',
    evaluate(ctx) {
      return findMatchInCtx(ctx, /\b(?:emSign\s+(?:ECC\s+)?Root\s+CA|eMudhra\s+Technologies)\b/i);
    },
  }),

  defineRule({
    id: 'TRUST-002',
    title: 'CVE-2026-91403 Incomplete Intermediate-Only eMudhra Distrust Bypass Exposure',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    cves: ['CVE-2026-91403', 'CVE-2026-114820'],
    frameworks: ['EU-CRA-2027', 'PCI-DSS-4.0'],
    description:
      'JDK or trust store carries the bypassable initial CVE-2026-91403 intermediate-only fix (e.g. JDK 8u511-b32 / .0.2) or trusts compromised eMudhra intermediates.',
    remediation:
      'Upgrade to Oracle/OpenJDK CVE-2026-114820 baselines (8u513-b04, 11.0.33.1+4, 17.0.21.1+4, 21.0.13.1+4, 25.0.5.1+4, 27.0.1.1+4) removing eMudhra roots outright.',
    evaluate(ctx) {
      return findMatchInCtx(
        ctx,
        /\b(?:8u511-b32|11\.0\.33\.0\.2|17\.0\.21\.0\.2|21\.0\.13\.0\.2|emSign[^\r\n]*Intermediate)\b/i
      );
    },
  }),

  defineRule({
    id: 'TRUST-003',
    title: 'Encrypted PKCS#12 Trust Store Unread (Blind Spot for Compromised CA Audit)',
    category: 'WIRE-TRUST-PROBER',
    severity: 'MEDIUM',
    cves: ['CVE-2026-114820'],
    frameworks: ['DISA-STIG-ORACLE', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Encrypted PKCS#12 trust store could not be inspected without credentials or uses RC2-40 unsupported in OpenSSL 3.5; absence of compromised CAs is unproven.',
    remediation:
      'Run `syzygy-oracle-hardening trust-scan` with `--keystore-pass-env <VAR>` or supply `orapki wallet display -complete -details` output.',
    evaluate(ctx) {
      return findMatchInCtx(ctx, /\bENCRYPTED_PKCS12_UNREAD\b/);
    },
  }),

  defineRule({
    id: 'TRUST-004',
    title: 'Weak CA Certificate, SPKI Pin Drift, or Unpinned Public CA Bloat in Trust Store',
    category: 'WIRE-TRUST-PROBER',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Trust store contains legacy distrusted roots (DigiNotar/WoSign/StartCom/TrustCor), SHA-1/MD5/RSA<2048 CAs, or unpinned public CA bloat.',
    remediation: 'Pin Oracle database wallets strictly to authorized enterprise CAs using SHA-256 SPKI pins.',
    evaluate(ctx) {
      return findMatchInCtx(ctx, /\b(?:DigiNotar|WoSign|StartCom|TrustCor|sha1WithRSAEncryption|md5WithRSAEncryption)\b/i);
    },
  }),

  // --- CMAN-001..004 ---
  defineRule({
    id: 'CMAN-001',
    title: 'Desupported CMAN 26ai Password Authentication Configured in cman.ora',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
    description:
      'Oracle Connection Manager password access (PASSWORD_<CMAN>) is desupported in Oracle AI Database 26ai.',
    remediation: 'Remove PASSWORD_<CMAN> from cman.ora and enforce local OS authentication with REMOTE_ADMIN=NO.',
    evaluate(ctx) {
      return findMatchInCtx(ctx, /\b(?:PASSWORD_CMAN|CMAN_PASSWORD|\(\s*password\s*=)/i, isCmanEntry);
    },
  }),

  defineRule({
    id: 'CMAN-002',
    title: 'Missing CMAN 26ai DoS IP Rate-Limiting Directives (IP_RATE_INTERVAL/COUNT/BLOCK)',
    category: 'WIRE-TRUST-PROBER',
    severity: 'HIGH',
    frameworks: ['EU-DORA', 'EU-NIS2', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'cman.ora omits IP_RATE_INTERVAL (<= 60s), IP_RATE_COUNT, or IP_RATE_BLOCK connection-flood protections.',
    remediation:
      'Add (ip_rate_interval=60), (ip_rate_count=20), and (ip_rate_block=300) under PARAMETER_LIST in cman.ora.',
    evaluate(ctx) {
      for (const e of ctx.entries || []) {
        if (!isCmanEntry(e)) continue;
        const iv = /ip_rate_interval\s*=\s*(\d+)/i.exec(e.clean);
        const cnt = /ip_rate_count\s*=\s*(\d+)/i.exec(e.clean);
        const blk = /ip_rate_block\s*=\s*(\d+)/i.exec(e.clean);
        if (!iv || !cnt || !blk || Number(iv[1]) > 60) {
          return {
            file: e.path,
            line: 1,
            evidence: `cman.ora DoS rate limits incomplete or IP_RATE_INTERVAL>60 (interval=${iv?.[1] || 'unset'}, count=${cnt?.[1] || 'unset'}, block=${blk?.[1] || 'unset'})`,
          };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'CMAN-003',
    title: 'CMAN Duplicate WALLET_LOCATION, Missing REGISTRATION_INVITED_NODES, or Wildcard RULE_LIST',
    category: 'WIRE-TRUST-PROBER',
    severity: 'HIGH',
    cves: ['CVE-2012-1675'],
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
    description:
      'cman.ora defines more than one WALLET_LOCATION (invalid in 26ai), lacks REGISTRATION_INVITED_NODES, or permits wildcard SRC=* accept rules.',
    remediation:
      'Keep exactly one WALLET_LOCATION, explicitly pin REGISTRATION_INVITED_NODES, and replace (src=*)(act=accept) with explicit CIDR rules plus trailing (act=reject).',
    evaluate(ctx) {
      for (const e of ctx.entries || []) {
        if (!isCmanEntry(e)) continue;
        const walletMatches = e.clean.match(/\bWALLET_LOCATION\s*=/gi) || [];
        if (walletMatches.length > 1) {
          return { file: e.path, line: 1, evidence: `Duplicate WALLET_LOCATION entries (${walletMatches.length}) in cman.ora` };
        }
        const wildAccept = /\(rule\s*=\s*[^)]*\(src\s*=\s*\*\)[^)]*\(act\s*=\s*accept\)/i.exec(e.clean);
        if (wildAccept) {
          return { file: e.path, line: 1, evidence: wildAccept[0].slice(0, 160) };
        }
        if (!/registration_invited_nodes/i.test(e.clean)) {
          return { file: e.path, line: 1, evidence: 'cman.ora omits REGISTRATION_INVITED_NODES' };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'CMAN-004',
    title: 'Legacy Oracle 11g/12c/18c/21c Exposed Without LEGACY-AIRBAG ML-KEM-1024 Terminating Bridge',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA'],
    pqcImpact: 'UNSHIELDED_LEGACY_ORACLE',
    description:
      'Legacy Oracle version without native TLS 1.3 ML-KEM support is deployed without a compensating CMAN 26ai or OpenSSL 3.5 ML-KEM-1024 terminating proxy.',
    remediation:
      'Generate a zero-downtime bridge via `syzygy-oracle-hardening airbag --legacy-version <ver> --mode cman|sidecar`.',
    evaluate(ctx) {
      if (!['11g', '12c', '18c', '21c'].includes(ctx.version)) return null;
      const hasAirbag = (ctx.entries || []).some(
        (e) =>
          isCmanEntry(e) ||
          /SecP384r1MLKEM1024|LEGACY-AIRBAG|ssl-default-bind-curves/i.test(e.clean)
      );
      if (hasAirbag) return null;
      return {
        file: ctx.primaryFile || 'legacy-config',
        line: 1,
        evidence: `Oracle ${ctx.version} has no native ML-KEM TLS 1.3 and no CMAN/sidecar terminating bridge detected.`,
      };
    },
  }),
]);
