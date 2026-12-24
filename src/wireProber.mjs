/**
 * @fileoverview Live Non-Destructive Multi-Protocol Oracle Wire Prober (v3.0.0).
 *
 * Zero external dependencies — pure Node.js (>=18) ESM built-ins only (`node:net`,
 * `node:tls`, `node:http`, `node:https`, `node:crypto`).
 *
 * Implements strictly non-destructive, zero-credential, zero-crash network probes:
 *   1. Universal RFC 8446 §4.2.8 empty-`key_share` HelloRetryRequest (HRR) PQC
 *      NamedGroup prober (`0x11ED` SecP384r1MLKEM1024, `0x11EC` X25519MLKEM768,
 *      `0x11EB` SecP256r1MLKEM768, `0x0202` MLKEM1024) — works on ALL Node >=18
 *      and NEVER relies on empty `socket.getEphemeralKeyInfo()`.
 *   2. 2-Segment TCP MSS (`>1,460 B`) `SecP384r1MLKEM1024` ClientHello middlebox
 *      blackhole / TCP-RST / extension-strip prober using legal RFC 7685 padding.
 *   3. Full TLS 1.3 certificate, mTLS `CertificateRequest`, ML-DSA-87 OID
 *      (`2.16.840.1.101.3.4.3.19`) and `ezTLS` (TCPS + TCP-NNE) fingerprinter.
 *   4. Safe TNS + pre-auth ANO/NA (`0xDEADBEAF`) + non-destructive Oracle24Shell
 *      (`CVE-2026-127507`) `(SERVICE_NAME=<svc>XDB)(PRESENTATION=HTTP)(SESSION=RAW)`
 *      prober — ZERO `Authorization` headers, ZERO `service_register`, pre-auth TCP FIN.
 *   5. Read-only ORDS 26.3 / APEX 26.x / Private Agent Factory MCP HTTP prober.
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import * as matrix from './matrix.mjs';

export const WIRE_PROBER_MAX_TARGETS = 16;
export const DEFAULT_WIRE_TIMEOUT_MS = 4000;
export const DEFAULT_WIRE_RATE_MS = 150;

/**
 * Canonical IANA TLS 1.3 Supported Groups codepoints (RFC 8446 / RFC 10024 / draft-ietf-tls-mlkem).
 */
export const TLS_NAMED_GROUPS = Object.freeze({
  SecP384r1MLKEM1024: 0x11ed, // 4589 — RFC 10024 (CNSA 2.0 Level 5 + FIPS 140-3 hybrid)
  X25519MLKEM768: 0x11ec, // 4588 — NIST Level 3 hybrid (OpenSSL 3.5 default)
  SecP256r1MLKEM768: 0x11eb, // 4587 — NIST Level 3 hybrid
  MLKEM1024: 0x0202, // 514  — pure ML-KEM-1024 (draft-ietf-tls-mlkem)
  MLKEM768: 0x0201, // 513  — pure ML-KEM-768
  MLKEM512: 0x0200, // 512  — pure ML-KEM-512
  x25519: 0x001d, // 29   — classical ECDHE
  secp256r1: 0x0017, // 23   — classical P-256
  secp384r1: 0x0018, // 24   — classical P-384
  secp521r1: 0x0019, // 25   — classical P-521
});

export const TLS_GROUP_NAMES = Object.freeze(
  Object.fromEntries(Object.entries(TLS_NAMED_GROUPS).map(([k, v]) => [v, k]))
);

export const TLS_CIPHER_NAMES = Object.freeze({
  0x1301: 'TLS_AES_128_GCM_SHA256',
  0x1302: 'TLS_AES_256_GCM_SHA384',
  0x1303: 'TLS_CHACHA20_POLY1305_SHA256',
  0xc030: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  0xc02f: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  0xc02c: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  0xc02b: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
  0x009f: 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384',
});

/** RFC 8446 §4.1.3 HelloRetryRequest SHA-256("HelloRetryRequest") magic random. */
const HRR_MAGIC_RANDOM = Buffer.from(
  'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c',
  'hex'
);

/** DER-encoded OID bytes for PQC & weak signature detection in raw X.509 certificates. */
const DER_OID_ML_DSA_87 = Buffer.from('0609608648016503040313', 'hex'); // 2.16.840.1.101.3.4.3.19
const DER_OID_ML_DSA_65 = Buffer.from('0609608648016503040312', 'hex'); // 2.16.840.1.101.3.4.3.18
const DER_OID_ML_DSA_44 = Buffer.from('0609608648016503040311', 'hex'); // 2.16.840.1.101.3.4.3.17
const DER_OID_SHA1_RSA = Buffer.from('06092a864886f70d010105', 'hex'); // 1.2.840.113549.1.1.5
const DER_OID_MD5_RSA = Buffer.from('06092a864886f70d010104', 'hex'); // 1.2.840.113549.1.1.4
const DER_OID_ECDSA_SHA1 = Buffer.from('06072a8648ce3d0401', 'hex'); // 1.2.840.10045.4.1

/** TNS packet types (Oracle Net Services wire framing). */
export const TNS_PACKET_TYPES = Object.freeze({
  CONNECT: 1,
  ACCEPT: 2,
  ACK: 3,
  REFUSE: 4,
  REDIRECT: 5,
  DATA: 6,
  NULL: 7,
  ABORT: 9,
  RESEND: 11,
  MARKER: 12,
});

/**
 * Build canonical v3.0 URI envelope matching Lock #1 across all modules.
 */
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
  evidence,
  location,
  cves = [],
  frameworks = ['NSA-CNSA-2.0'],
  remediation,
}) {
  return {
    ruleId,
    severity,
    title,
    category,
    file: location || 'live-wire',
    line: 1,
    evidence,
    cves,
    frameworks,
    remediation,
  };
}

/**
 * Enforce CLI target hard cap (`1 <= maxTargets <= 16`).
 * @param {Array<unknown>} targets
 * @param {number} [maxTargets=WIRE_PROBER_MAX_TARGETS]
 */
export function enforceTargetCap(targets, maxTargets = WIRE_PROBER_MAX_TARGETS) {
  const cap = Number(maxTargets);
  if (!Number.isInteger(cap) || cap < 1 || cap > WIRE_PROBER_MAX_TARGETS) {
    throw new Error(
      `Invalid --max-targets value "${maxTargets}". Allowed range is 1..${WIRE_PROBER_MAX_TARGETS}.`
    );
  }
  if (!Array.isArray(targets) || targets.length === 0) {
    throw new Error('At least one live probe target (host:port or URL) is required.');
  }
  if (targets.length > cap) {
    throw new Error(
      `Target count (${targets.length}) exceeds safety guardrail --max-targets=${cap} (hard maximum ${WIRE_PROBER_MAX_TARGETS}).`
    );
  }
  return cap;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isIpLiteral(host) {
  return net.isIP(String(host || '').replace(/^\[|\]$/g, '')) !== 0;
}

function u16(n) {
  const b = Buffer.allocUnsafe(2);
  b.writeUInt16BE(n & 0xffff, 0);
  return b;
}

function u24(n) {
  const b = Buffer.allocUnsafe(3);
  b[0] = (n >>> 16) & 0xff;
  b[1] = (n >>> 8) & 0xff;
  b[2] = n & 0xff;
  return b;
}

function tlsExt(type, body) {
  return Buffer.concat([u16(type), u16(body.length), body]);
}

/**
 * Construct a valid RFC 8446 TLS 1.3 (or TLS 1.2 downgrade) ClientHello record.
 *
 * Uses RFC 8446 §4.2.8 legal empty `key_share` (`client_shares` length = 0) so ANY
 * Node.js >=18 runtime can deterministically probe server-supported ML-KEM groups
 * via HelloRetryRequest without requiring native OpenSSL 3.5 key-share math.
 *
 * Optional `targetRecordBytes` uses legal RFC 7685 `padding` (ext `0x0015`) to reach
 * exact `SecP384r1MLKEM1024` (~2,050 B) wire length across 2 TCP MSS segments.
 *
 * @param {object} opts
 * @param {number[]} opts.groups - IANA NamedGroup codepoints
 * @param {boolean} [opts.tls13=true] - Offer TLS 1.3 (`supported_versions=0x0304`) vs TLS 1.2 only
 * @param {string} [opts.serverName] - Optional SNI hostname
 * @param {number} [opts.targetRecordBytes=0] - Optional exact padded TLS record length (RFC 7685)
 * @returns {Buffer}
 */
export function buildTlsClientHello({
  groups = [TLS_NAMED_GROUPS.SecP384r1MLKEM1024],
  tls13 = true,
  serverName = '',
  targetRecordBytes = 0,
} = {}) {
  const random = crypto.randomBytes(32);
  const sessionId = crypto.randomBytes(32);

  const cipherCodes = tls13
    ? [0x1302, 0x1301, 0x1303, 0xc030, 0xc02c]
    : [0xc030, 0xc02f, 0xc02c, 0xc02b, 0x009f];
  const ciphersBuf = Buffer.concat(cipherCodes.map((c) => u16(c)));

  const extensions = [];

  // 0x0000 server_name (only for hostnames, never raw IPv4/IPv6 literals per RFC 6066)
  if (serverName && !isIpLiteral(serverName)) {
    const nameBytes = Buffer.from(serverName, 'ascii');
    const entry = Buffer.concat([Buffer.from([0x00]), u16(nameBytes.length), nameBytes]);
    extensions.push(tlsExt(0x0000, Buffer.concat([u16(entry.length), entry])));
  }

  // 0x000a supported_groups
  const groupBytes = Buffer.concat(groups.map((g) => u16(g)));
  extensions.push(tlsExt(0x000a, Buffer.concat([u16(groupBytes.length), groupBytes])));

  // 0x000b ec_point_formats (uncompressed = 0)
  extensions.push(tlsExt(0x000b, Buffer.from([0x01, 0x00])));

  // 0x000d signature_algorithms (ECDSA, RSA-PSS, RSA-PKCS1, ML-DSA-44/65/87)
  const sigAlgs = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0904, 0x0905, 0x0906,
  ];
  const sigBytes = Buffer.concat(sigAlgs.map((s) => u16(s)));
  extensions.push(tlsExt(0x000d, Buffer.concat([u16(sigBytes.length), sigBytes])));

  if (tls13) {
    // 0x002b supported_versions: TLS 1.3 (0x0304) strictly
    extensions.push(tlsExt(0x002b, Buffer.from([0x02, 0x03, 0x04])));
    // 0x002d psk_key_exchange_modes: psk_dhe_ke (1)
    extensions.push(tlsExt(0x002d, Buffer.from([0x01, 0x01])));
    // 0x0033 key_share: RFC 8446 §4.2.8 legal empty client_shares vector (length 0)
    extensions.push(tlsExt(0x0033, u16(0)));
  }

  const buildWithExts = (extList) => {
    const extBuf = Buffer.concat(extList);
    const body = Buffer.concat([
      u16(0x0303), // legacy_version = TLS 1.2
      random,
      Buffer.from([sessionId.length]),
      sessionId,
      u16(ciphersBuf.length),
      ciphersBuf,
      Buffer.from([0x01, 0x00]), // legacy_compression_methods = null
      u16(extBuf.length),
      extBuf,
    ]);
    const handshake = Buffer.concat([Buffer.from([0x01]), u24(body.length), body]);
    return Buffer.concat([Buffer.from([0x16, 0x03, 0x01]), u16(handshake.length), handshake]);
  };

  let record = buildWithExts(extensions);
  if (targetRecordBytes > 0 && record.length + 4 < targetRecordBytes) {
    // RFC 7685 padding extension (0x0015) filled with NUL octets
    const padLen = targetRecordBytes - record.length - 4;
    extensions.push(tlsExt(0x0015, Buffer.alloc(padLen, 0x00)));
    record = buildWithExts(extensions);
  }
  return record;
}

/**
 * Parse raw TLS server response record(s) into ServerHello / HelloRetryRequest / Alert metadata.
 * @param {Buffer} buf
 */
export function parseTlsServerResponse(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 5) {
    return { status: 'INCOMPLETE', recordType: null, isHrr: false };
  }
  const recordType = buf[0];
  const recordLen = buf.readUInt16BE(3);
  if (buf.length < 5 + recordLen) {
    return { status: 'INCOMPLETE', recordType, recordLen, isHrr: false };
  }
  const payload = buf.subarray(5, 5 + recordLen);

  // TLS Alert (0x15)
  if (recordType === 0x15 && payload.length >= 2) {
    return {
      status: 'ALERT',
      recordType,
      alertLevel: payload[0],
      alertDescription: payload[1],
      isHrr: false,
    };
  }

  // TLS Handshake (0x16) -> ServerHello (0x02)
  if (recordType === 0x16 && payload.length >= 4 && payload[0] === 0x02) {
    const hsLen = (payload[1] << 16) | (payload[2] << 8) | payload[3];
    const sh = payload.subarray(4, 4 + hsLen);
    if (sh.length < 38) {
      return { status: 'MALFORMED_SERVER_HELLO', recordType, isHrr: false };
    }
    let off = 0;
    const legacyVersion = sh.readUInt16BE(off);
    off += 2;
    const random = sh.subarray(off, off + 32);
    off += 32;
    const isHrr = random.equals(HRR_MAGIC_RANDOM);
    const sidLen = sh[off];
    off += 1 + sidLen;
    if (off + 3 > sh.length) {
      return { status: 'MALFORMED_SERVER_HELLO', recordType, isHrr };
    }
    const cipherSuite = sh.readUInt16BE(off);
    off += 2;
    off += 1; // compression method

    let selectedVersion = legacyVersion;
    let selectedGroup = null;
    const extensions = [];

    if (off + 2 <= sh.length) {
      const extTotal = sh.readUInt16BE(off);
      off += 2;
      const extEnd = Math.min(sh.length, off + extTotal);
      while (off + 4 <= extEnd) {
        const extType = sh.readUInt16BE(off);
        const extLen = sh.readUInt16BE(off + 2);
        off += 4;
        const extData = sh.subarray(off, Math.min(extEnd, off + extLen));
        off += extLen;
        extensions.push(extType);
        if (extType === 0x002b && extData.length >= 2) {
          selectedVersion = extData.readUInt16BE(0);
        } else if (extType === 0x0033 && extData.length >= 2) {
          selectedGroup = extData.readUInt16BE(0);
        }
      }
    }

    return {
      status: isHrr ? 'HELLO_RETRY_REQUEST' : 'SERVER_HELLO',
      recordType,
      isHrr,
      selectedVersion,
      tlsVersionLabel:
        selectedVersion === 0x0304
          ? 'TLSv1.3'
          : selectedVersion === 0x0303
            ? 'TLSv1.2'
            : `0x${selectedVersion.toString(16)}`,
      cipherSuite,
      cipherSuiteName: TLS_CIPHER_NAMES[cipherSuite] || `0x${cipherSuite.toString(16)}`,
      selectedGroup,
      selectedGroupName: selectedGroup !== null ? TLS_GROUP_NAMES[selectedGroup] || `0x${selectedGroup.toString(16)}` : null,
      extensions,
      rawBytes: 5 + recordLen,
    };
  }

  return { status: 'NON_TLS_RESPONSE', recordType, isHrr: false };
}

/**
 * Send a raw ClientHello over `node:net`, optionally splitting across 2 TCP segments
 * at `splitOffset` to deterministically test middlebox MTU/fragmentation handling.
 */
function sendRawTlsProbe(host, port, clientHello, { timeoutMs = DEFAULT_WIRE_TIMEOUT_MS, splitOffset = 0, splitDelayMs = 15 } = {}) {
  return new Promise((resolve) => {
    const started = performance.now();
    let settled = false;
    let chunks = [];
    let totalLen = 0;

    const done = (result) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({
        ...result,
        rttMs: Number((performance.now() - started).toFixed(2)),
        clientHelloBytes: clientHello.length,
      });
    };

    const socket = net.createConnection({ host, port });
    socket.setNoDelay(true);
    socket.setTimeout(timeoutMs);

    socket.on('connect', () => {
      if (splitOffset > 0 && splitOffset < clientHello.length) {
        socket.write(clientHello.subarray(0, splitOffset));
        setTimeout(() => {
          if (!settled && !socket.destroyed) {
            socket.write(clientHello.subarray(splitOffset));
          }
        }, splitDelayMs);
      } else {
        socket.write(clientHello);
      }
    });

    socket.on('data', (chunk) => {
      chunks.push(chunk);
      totalLen += chunk.length;
      const merged = Buffer.concat(chunks, totalLen);
      const parsed = parseTlsServerResponse(merged);
      if (parsed.status !== 'INCOMPLETE' || totalLen >= 16384) {
        done(parsed);
      }
    });

    socket.on('timeout', () => done({ status: 'TIMEOUT', isHrr: false }));
    socket.on('error', (err) =>
      done({
        status: err.code === 'ECONNRESET' ? 'TCP_RST' : 'CONNECT_ERROR',
        errorCode: err.code || 'ERR',
        errorMessage: err.message,
        isHrr: false,
      })
    );
    socket.on('end', () => {
      const merged = Buffer.concat(chunks, totalLen);
      done(merged.length > 0 ? parseTlsServerResponse(merged) : { status: 'EOF_CLOSED', isHrr: false });
    });
  });
}

/**
 * Inspect peer X.509 certificate, ML-DSA-87 OIDs, weak algorithms, mTLS enforcement,
 * and `ezTLS` self-signed ephemeral cert fingerprints via `node:tls`.
 * NEVER calls `socket.getEphemeralKeyInfo()` (returns `{}` on Node 22.23 / OpenSSL 3.5.9).
 */
function inspectTlsCertAndMtls(host, port, { timeoutMs = DEFAULT_WIRE_TIMEOUT_MS, serverName } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (out) => {
      if (settled) return;
      settled = true;
      resolve(out);
    };

    const connectOpts = {
      host,
      port,
      rejectUnauthorized: false,
      minVersion: 'TLSv1.2',
      ...(serverName && !isIpLiteral(serverName) ? { servername: serverName } : {}),
    };

    // On Node >=22.20 (OpenSSL 3.5+), offer hybrid ML-KEM curves in addition to classical
    // so even pure-PQC-only servers complete the handshake for certificate inspection.
    const nodeMajorMinor = process.versions.node.split('.').map(Number);
    if (nodeMajorMinor[0] > 22 || (nodeMajorMinor[0] === 22 && nodeMajorMinor[1] >= 20)) {
      connectOpts.ecdhCurve = 'SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-384:P-256';
    }

    const sock = tls.connect(connectOpts);
    sock.setTimeout(timeoutMs);

    let capturedCert = null;
    let tlsProtocol = null;
    let tlsCipher = null;
    let mtlsRequired = false;

    const analyzePeerCert = () => {
      if (capturedCert) return;
      try {
        const peer = sock.getPeerCertificate(true);
        tlsProtocol = sock.getProtocol ? sock.getProtocol() : null;
        tlsCipher = sock.getCipher ? sock.getCipher() : null;
        if (!peer || !peer.raw || !Buffer.isBuffer(peer.raw)) return;
        const raw = peer.raw;
        const x509 = new crypto.X509Certificate(raw);
        const pub = x509.publicKey;
        const keyDetails = pub.asymmetricKeyDetails || {};
        const hasMlDsa87 = raw.includes(DER_OID_ML_DSA_87);
        const hasMlDsa65 = raw.includes(DER_OID_ML_DSA_65);
        const hasMlDsa44 = raw.includes(DER_OID_ML_DSA_44);
        const hasWeakHash =
          raw.includes(DER_OID_SHA1_RSA) ||
          raw.includes(DER_OID_MD5_RSA) ||
          raw.includes(DER_OID_ECDSA_SHA1);
        const isSelfSigned = x509.subject === x509.issuer;
        const isChainUntrusted = !sock.authorized;
        const spkiDer = pub.export({ type: 'spki', format: 'der' });
        const spkiSha256 = crypto.createHash('sha256').update(spkiDer).digest('base64');

        capturedCert = {
          subject: x509.subject,
          issuer: x509.issuer,
          serialNumber: x509.serialNumber,
          validFrom: x509.validFrom,
          validTo: x509.validTo,
          fingerprint256: x509.fingerprint256,
          spkiSha256,
          keyType: hasMlDsa87
            ? 'ML-DSA-87'
            : hasMlDsa65
              ? 'ML-DSA-65'
              : hasMlDsa44
                ? 'ML-DSA-44'
                : pub.asymmetricKeyType || 'unknown',
          rsaBits: keyDetails.modulusLength || null,
          namedCurve: keyDetails.namedCurve || null,
          isMlDsa: hasMlDsa87 || hasMlDsa65 || hasMlDsa44,
          hasWeakHash,
          isSelfSigned,
          isCa: Boolean(x509.ca),
          authorizedBySystemCa: Boolean(sock.authorized),
          ezTlsEphemeralHeuristic: isSelfSigned && isChainUntrusted,
        };
      } catch {
        // Peer certificate may be unavailable if mTLS fails before TLS finishes
      }
    };

    sock.on('secureConnect', () => {
      analyzePeerCert();
      // In TLS 1.3, CertificateRequest alert arrives post-handshake on the first read/drain;
      // wait briefly (120 ms) before closing to catch TLS 1.3 post-handshake mTLS alerts.
      setTimeout(() => {
        if (!settled) {
          sock.end();
          finish({
            connected: true,
            tlsProtocol,
            tlsCipher: tlsCipher?.name || null,
            mtlsRequired,
            cert: capturedCert,
          });
        }
      }, 120);
    });

    sock.on('error', (err) => {
      analyzePeerCert();
      const msg = String(err.message || '');
      const code = String(err.code || '');
      if (
        /certificate.?required|handshake.?failure|bad.?certificate|ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED|ERR_SSL_SSLV3_ALERT_HANDSHAKE_FAILURE/i.test(
          `${code} ${msg}`
        )
      ) {
        mtlsRequired = true;
      }
      sock.destroy();
      finish({
        connected: Boolean(capturedCert),
        tlsProtocol,
        tlsCipher: tlsCipher?.name || null,
        mtlsRequired,
        cert: capturedCert,
        handshakeError: `${code}: ${msg}`,
      });
    });

    sock.on('timeout', () => {
      sock.destroy();
      finish({ connected: false, mtlsRequired: false, cert: capturedCert, handshakeError: 'TIMEOUT' });
    });
  });
}

/**
 * Probe a TCPS / HTTPS endpoint for TLS 1.3 ML-KEM NamedGroup support, preference order,
 * active classical/TLS 1.2 downgrade resistance, mTLS enforcement, ML-DSA cert OIDs, and `ezTLS`.
 *
 * @param {string} host
 * @param {number} port
 * @param {object} [opts]
 */
export async function probeTlsPqcHrr(host, port, opts = {}) {
  const timeoutMs = opts.timeoutMs || DEFAULT_WIRE_TIMEOUT_MS;
  const serverName = opts.serverName || host;
  const rateMs = opts.rateMs ?? 20;

  const pqcProbes = {};
  const isolatedGroups = [
    ['SecP384r1MLKEM1024', TLS_NAMED_GROUPS.SecP384r1MLKEM1024],
    ['X25519MLKEM768', TLS_NAMED_GROUPS.X25519MLKEM768],
    ['SecP256r1MLKEM768', TLS_NAMED_GROUPS.SecP256r1MLKEM768],
    ['MLKEM1024', TLS_NAMED_GROUPS.MLKEM1024],
  ];

  for (const [name, code] of isolatedGroups) {
    const ch = buildTlsClientHello({ groups: [code], tls13: true, serverName });
    const res = await sendRawTlsProbe(host, port, ch, { timeoutMs });
    pqcProbes[name] = {
      codepoint: `0x${code.toString(16).padStart(4, '0')}`,
      supported:
        res.status === 'HELLO_RETRY_REQUEST' &&
        res.selectedGroup === code &&
        res.selectedVersion === 0x0304,
      status: res.status,
      selectedGroup: res.selectedGroupName || null,
      cipherSuite: res.cipherSuiteName || null,
      rttMs: res.rttMs,
    };
    if (rateMs > 0) await sleep(rateMs);
  }

  // Ordered preference probe: offers CNSA 2.0 SecP384r1MLKEM1024 first, then ML-KEM-768, then classical
  const orderedCh = buildTlsClientHello({
    groups: [
      TLS_NAMED_GROUPS.SecP384r1MLKEM1024,
      TLS_NAMED_GROUPS.X25519MLKEM768,
      TLS_NAMED_GROUPS.x25519,
      TLS_NAMED_GROUPS.secp384r1,
    ],
    tls13: true,
    serverName,
  });
  const orderedRes = await sendRawTlsProbe(host, port, orderedCh, { timeoutMs });
  if (rateMs > 0) await sleep(rateMs);

  // Classical-only TLS 1.3 downgrade probe (catches Oracle default `(hybrid,ec,weak,ml-kem)`)
  const classicalOnlyCh = buildTlsClientHello({
    groups: [TLS_NAMED_GROUPS.x25519, TLS_NAMED_GROUPS.secp256r1],
    tls13: true,
    serverName,
  });
  const classicalRes = await sendRawTlsProbe(host, port, classicalOnlyCh, { timeoutMs });
  if (rateMs > 0) await sleep(rateMs);

  // TLS 1.2 downgrade probe
  const tls12Ch = buildTlsClientHello({
    groups: [TLS_NAMED_GROUPS.x25519, TLS_NAMED_GROUPS.secp256r1],
    tls13: false,
    serverName,
  });
  const tls12Res = await sendRawTlsProbe(host, port, tls12Ch, { timeoutMs });
  if (rateMs > 0) await sleep(rateMs);

  // Certificate, mTLS & ezTLS inspection via node:tls
  const certInspect = await inspectTlsCertAndMtls(host, port, { timeoutMs, serverName });

  const supportedPqcGroups = Object.entries(pqcProbes)
    .filter(([, v]) => v.supported)
    .map(([k]) => k);

  const classicalTls13Accepted =
    classicalRes.status === 'HELLO_RETRY_REQUEST' || classicalRes.status === 'SERVER_HELLO';
  const tls12Accepted =
    tls12Res.status === 'SERVER_HELLO' && tls12Res.selectedVersion === 0x0303;

  const cnsa20PreferenceInversion =
    pqcProbes.SecP384r1MLKEM1024.supported &&
    orderedRes.selectedGroup !== null &&
    orderedRes.selectedGroup !== TLS_NAMED_GROUPS.SecP384r1MLKEM1024;

  const findings = [];
  const loc = `${host}:${port}`;

  if (supportedPqcGroups.length === 0) {
    findings.push(
      makeFinding({
        ruleId: 'WIRE-002',
        severity: 'CRITICAL',
        title: 'Live Endpoint Rejects All TLS 1.3 ML-KEM Post-Quantum Groups',
        location: loc,
        evidence: `HRR probes for 0x11ED (SecP384r1MLKEM1024) and 0x11EC (X25519MLKEM768) failed (${pqcProbes.SecP384r1MLKEM1024.status}/${pqcProbes.X25519MLKEM768.status}).`,
        frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'EU-NIS2'],
        remediation:
          'Upgrade to Oracle 19.33+Dec2026CSPU or 23.26.4+Dec2026CSPU, switch to next-gen OpenSSL 3.5 provider via crypto_provider, and set TLS_VERSION=(1.3) and TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem) in both sqlnet.ora and listener.ora.',
      })
    );
  }

  if (cnsa20PreferenceInversion) {
    findings.push(
      makeFinding({
        ruleId: 'WIRE-003',
        severity: 'HIGH',
        title: 'CNSA 2.0 ML-KEM-1024 Preference Inversion Detected on Wire',
        location: loc,
        evidence: `Ordered HRR [SecP384r1MLKEM1024, X25519MLKEM768, x25519] selected ${orderedRes.selectedGroupName} instead of SecP384r1MLKEM1024 (0x11ED).`,
        frameworks: ['NSA-CNSA-2.0'],
        remediation:
          'Configure server group preference to prioritize SecP384r1MLKEM1024 (NIST Level 5) ahead of X25519MLKEM768 and classical curves.',
      })
    );
  }

  if (classicalTls13Accepted || tls12Accepted) {
    findings.push(
      makeFinding({
        ruleId: 'WIRE-004',
        severity: 'CRITICAL',
        title: 'Active Classical / TLS 1.2 Downgrade Accepted on Wire',
        location: loc,
        evidence: `classicalTls13Accepted=${classicalTls13Accepted} (${classicalRes.selectedGroupName || classicalRes.status}), tls12Accepted=${tls12Accepted} (${tls12Res.status}).`,
        frameworks: ['NSA-CNSA-2.0', 'PCI-DSS-4.0', 'EU-DORA'],
        remediation:
          'Remove ec and weak tokens from TLS_KEY_EXCHANGE_GROUPS — set TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem) or (ml-kem) and pin TLS_VERSION=(1.3).',
      })
    );
  }

  if (certInspect.cert) {
    const c = certInspect.cert;
    if (c.ezTlsEphemeralHeuristic) {
      findings.push(
        makeFinding({
          ruleId: 'EZTLS-001',
          severity: 'HIGH',
          title: 'TCPS ezTLS Ephemeral Self-Signed Certificate Detected (Zero PKI Server Auth)',
          location: loc,
          evidence: `Self-signed non-CA certificate (subject=${c.subject}, authorized=${c.authorizedBySystemCa}, mtlsRequired=${certInspect.mtlsRequired}). Note: ezTLS binds session keys post-auth but provides NO PKI server or client certificate authentication.`,
          frameworks: ['NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0', 'PCI-DSS-4.0'],
          remediation:
            'Replace walletless ezTLS with CA-issued One-Way TLS or mTLS (TLS_CLIENT_AUTHENTICATION=TRUE) backed by WALLET_ROOT / OKV.',
        })
      );
    }

    const weakCert =
      c.hasWeakHash ||
      (c.keyType === 'rsa' && c.rsaBits !== null && c.rsaBits < 2048) ||
      (opts.requireMlDsa87 && c.keyType !== 'ML-DSA-87');
    if ((!certInspect.mtlsRequired && opts.requireMtls) || weakCert) {
      findings.push(
        makeFinding({
          ruleId: 'WIRE-006',
          severity: 'HIGH',
          title: 'Weak TLS Leaf Certificate or Missing mTLS Enforcement',
          location: loc,
          evidence: `keyType=${c.keyType}, rsaBits=${c.rsaBits}, weakHash=${c.hasWeakHash}, mtlsRequired=${certInspect.mtlsRequired}.`,
          frameworks: ['NSA-CNSA-2.0', 'DISA-STIG-ORACLE'],
          remediation:
            'Enforce TLS_CLIENT_AUTHENTICATION=TRUE for mTLS and provision SHA-256+ RSA>=3072/ECDSA-P384 or FIPS 204 ML-DSA-87 certificates.',
        })
      );
    }
  }

  return {
    host,
    port,
    pqcProbes,
    supportedPqcGroups,
    orderedPreference: {
      status: orderedRes.status,
      selectedGroup: orderedRes.selectedGroupName,
      cipherSuite: orderedRes.cipherSuiteName,
      cnsa20PreferenceInversion,
    },
    downgradeTests: {
      classicalTls13Accepted,
      classicalSelectedGroup: classicalRes.selectedGroupName || null,
      tls12Accepted,
      tls12CipherSuite: tls12Accepted ? tls12Res.cipherSuiteName : null,
    },
    certificate: certInspect.cert,
    mtlsRequired: certInspect.mtlsRequired,
    ezTlsNote:
      'Wallet-backed ezTLS may reuse an existing CA-signed server cert; verify server sqlnet.ora EZTLS=FALSE and client trust pinning to guarantee PKI authentication.',
    findings,
  };
}

/**
 * Probe for ML-KEM-1024 multi-segment ClientHello (`>1,460 B` TCP MSS) middlebox
 * blackholing, TCP RSTs, or PQC extension stripping.
 *
 * Uses legal RFC 7685 `padding` (`0x0015`) + empty `key_share` (`0x0033`) and explicit
 * 2-segment TCP write splitting at `splitOffset = 1400` bytes.
 *
 * @param {string} host
 * @param {number} port
 * @param {object} [opts]
 */
export async function probeMtuBlackhole(host, port, opts = {}) {
  const timeoutMs = opts.timeoutMs || DEFAULT_WIRE_TIMEOUT_MS;
  const serverName = opts.serverName || host;
  const splitOffset = opts.splitOffset || 1400;

  // 1. Baseline ~480 B classical control (single TCP segment)
  const baselineCh = buildTlsClientHello({
    groups: [TLS_NAMED_GROUPS.x25519, TLS_NAMED_GROUPS.secp384r1],
    tls13: true,
    serverName,
    targetRecordBytes: 480,
  });
  const baseline = await sendRawTlsProbe(host, port, baselineCh, { timeoutMs });

  // 2. Single-MSS boundary ~1,420 B X25519MLKEM768 probe
  const mssEdgeCh = buildTlsClientHello({
    groups: [TLS_NAMED_GROUPS.X25519MLKEM768, TLS_NAMED_GROUPS.x25519],
    tls13: true,
    serverName,
    targetRecordBytes: 1420,
  });
  const mssEdge = await sendRawTlsProbe(host, port, mssEdgeCh, { timeoutMs });

  // 3. Forced 2-segment ~2,050 B SecP384r1MLKEM1024 probe split explicitly at byte 1400
  const twoSegCh = buildTlsClientHello({
    groups: [TLS_NAMED_GROUPS.SecP384r1MLKEM1024, TLS_NAMED_GROUPS.x25519],
    tls13: true,
    serverName,
    targetRecordBytes: 2050,
  });
  const twoSeg = await sendRawTlsProbe(host, port, twoSegCh, {
    timeoutMs,
    splitOffset,
    splitDelayMs: opts.splitDelayMs ?? 15,
  });

  // Also send an unpadded 1-segment 0x11ED probe to distinguish middlebox stripping from server non-support
  const unpaddedPqcCh = buildTlsClientHello({
    groups: [TLS_NAMED_GROUPS.SecP384r1MLKEM1024, TLS_NAMED_GROUPS.x25519],
    tls13: true,
    serverName,
  });
  const unpaddedPqc = await sendRawTlsProbe(host, port, unpaddedPqcCh, { timeoutMs });

  let verdict = 'PASS';
  const findings = [];
  const loc = `${host}:${port}`;

  if (twoSeg.status === 'TIMEOUT') {
    verdict = 'BLACKHOLE_TIMEOUT';
  } else if (twoSeg.status === 'TCP_RST' || twoSeg.status === 'EOF_CLOSED') {
    verdict = 'TCP_RST';
  } else if (
    unpaddedPqc.selectedGroup === TLS_NAMED_GROUPS.SecP384r1MLKEM1024 &&
    twoSeg.selectedGroup !== TLS_NAMED_GROUPS.SecP384r1MLKEM1024
  ) {
    verdict = 'MIDDLEBOX_PQC_STRIP';
  } else if (
    twoSeg.status === 'HELLO_RETRY_REQUEST' &&
    twoSeg.selectedGroup === TLS_NAMED_GROUPS.x25519 &&
    unpaddedPqc.selectedGroup === TLS_NAMED_GROUPS.SecP384r1MLKEM1024
  ) {
    verdict = 'MIDDLEBOX_PQC_STRIP';
  }

  const deltaRttMs = Number((twoSeg.rttMs - baseline.rttMs).toFixed(2));
  const hrrPenaltyMs = Number(Math.max(0, twoSeg.rttMs - mssEdge.rttMs).toFixed(2));

  if (verdict !== 'PASS') {
    findings.push(
      makeFinding({
        ruleId: 'WIRE-005',
        severity: 'HIGH',
        title: `2-Segment SecP384r1MLKEM1024 ClientHello ${verdict} Detected`,
        location: loc,
        evidence: `baseline(${baseline.clientHelloBytes}B)=${baseline.status}/${baseline.rttMs}ms, twoSeg(${twoSeg.clientHelloBytes}B split@${splitOffset})=${twoSeg.status}/${twoSeg.selectedGroupName || 'none'}/${twoSeg.rttMs}ms (deltaRtt=${deltaRttMs}ms).`,
        frameworks: ['EU-DORA', 'EU-NIS2', 'NSA-CNSA-2.0'],
        remediation:
          'Upgrade or bypass middlebox/firewall/LB TLS DPI parsers that drop or strip multi-segment (>1,460 B MSS) TLS 1.3 ML-KEM-1024 ClientHello packets prior to PQC cutover.',
      })
    );
  }

  return {
    host,
    port,
    splitOffset,
    verdict,
    deltaRttMs,
    hrrPenaltyMs,
    probes: {
      baseline: { bytes: baseline.clientHelloBytes, status: baseline.status, rttMs: baseline.rttMs },
      mssEdge: {
        bytes: mssEdge.clientHelloBytes,
        status: mssEdge.status,
        selectedGroup: mssEdge.selectedGroupName || null,
        rttMs: mssEdge.rttMs,
      },
      twoSegmentMlKem1024: {
        bytes: twoSeg.clientHelloBytes,
        status: twoSeg.status,
        selectedGroup: twoSeg.selectedGroupName || null,
        rttMs: twoSeg.rttMs,
      },
    },
    findings,
  };
}

/**
 * Build a minimal 8-byte-header Oracle Net TNS CONNECT packet (`type = 1`).
 * @param {string} connectData
 */
export function buildTnsConnectPacket(connectData) {
  const payload = Buffer.from(connectData, 'ascii');
  const headerLen = 58;
  const totalLen = headerLen + payload.length;
  const pkt = Buffer.alloc(totalLen, 0);

  // 8-byte TNS header
  pkt.writeUInt16BE(totalLen, 0); // Packet length
  pkt.writeUInt16BE(0x0000, 2); // Packet checksum
  pkt[4] = TNS_PACKET_TYPES.CONNECT; // Packet type = 1
  pkt[5] = 0x00; // Reserved
  pkt.writeUInt16BE(0x0000, 6); // Header checksum

  // 50-byte CONNECT body
  pkt.writeUInt16BE(318, 8); // Version (318 = 19c/23ai/26ai compatible)
  pkt.writeUInt16BE(300, 10); // Minimum compatible version
  pkt.writeUInt16BE(0x0c41, 12); // Service options
  pkt.writeUInt16BE(8192, 14); // SDU size
  pkt.writeUInt16BE(65535, 16); // Maximum TDU size
  pkt.writeUInt16BE(0x4f98, 18); // NT protocol characteristics
  pkt.writeUInt16BE(0x0000, 20); // Line turnaround
  pkt.writeUInt16BE(0x0001, 22); // Value of 1 in hardware
  pkt.writeUInt16BE(payload.length, 24); // Connect data length
  pkt.writeUInt16BE(headerLen, 26); // Connect data offset (58)
  pkt.writeUInt32BE(0x00000000, 28); // Max receivable connect data
  pkt[32] = 0x41; // Connect flags 0
  pkt[33] = 0x41; // Connect flags 1

  payload.copy(pkt, headerLen);
  return pkt;
}

/**
 * Build a benign pre-auth Oracle Net ANO/NA capability negotiation DATA packet (`0xDEADBEAF`).
 * Terminates strictly before O3LOGON/O5LOGON/O7LOGON authentication (zero failed logins).
 */
export function buildTnsAnoProbePacket() {
  // Minimal ANO/NA supervisor + encryption capability probe (magic 0xDEADBEAF)
  const naBody = Buffer.from([
    0xde, 0xad, 0xbe, 0xaf, // NA magic
    0x00, 0x3b, // Packet length (59)
    0x13, 0x00, 0x00, 0x00, // Client NA version
    0x00, 0x02, // 2 services: supervisor (4) + encryption (2)
    0x00, 0x00, // Flags
    // Service 4 (Supervisor)
    0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x13, 0x00, 0x00, 0x00,
    // Service 2 (Encryption: probe AES256=17, EZTLS=22, NO_ENCRYPTION=0)
    0x00, 0x02, 0x00, 0x02, 0x00, 0x00,
    0x00, 0x04, 0x00, 0x01, 0x13, 0x00, 0x00, 0x00,
    0x00, 0x03, 0x00, 0x01, 0x11, 0x16, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]);
  const totalLen = 10 + naBody.length;
  const pkt = Buffer.alloc(totalLen, 0);
  pkt.writeUInt16BE(totalLen, 0);
  pkt[4] = TNS_PACKET_TYPES.DATA;
  // 2-byte data flags = 0x0000 at bytes 8..9
  naBody.copy(pkt, 10);
  return pkt;
}

/**
 * Parse raw TNS packet header + ASCII body.
 */
export function parseTnsPacket(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) {
    return { valid: false, type: null, payload: Buffer.alloc(0), text: '' };
  }
  const length = buf.readUInt16BE(0);
  const type = buf[4];
  const payload = buf.subarray(8, Math.min(buf.length, length || buf.length));
  return {
    valid: true,
    length,
    type,
    typeName:
      Object.entries(TNS_PACKET_TYPES).find(([, v]) => v === type)?.[0] || `TYPE_${type}`,
    payload,
    text: payload.toString('latin1'),
  };
}

function sendTnsExchange(host, port, packets, { timeoutMs = DEFAULT_WIRE_TIMEOUT_MS, followUpText = null } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const received = [];
    const sock = net.createConnection({ host, port });
    sock.setNoDelay(true);
    sock.setTimeout(timeoutMs);

    const finish = (status, extra = {}) => {
      if (settled) return;
      settled = true;
      sock.end();
      sock.destroy();
      resolve({ status, received, ...extra });
    };

    let step = 0;
    sock.on('connect', () => {
      sock.write(packets[0]);
      step = 1;
    });

    sock.on('data', (chunk) => {
      const parsed = parseTnsPacket(chunk);
      received.push({ raw: chunk, parsed });
      if (step < packets.length && parsed.type === TNS_PACKET_TYPES.ACCEPT) {
        sock.write(packets[step]);
        step += 1;
        return;
      }
      if (followUpText && step === packets.length && parsed.type === TNS_PACKET_TYPES.ACCEPT) {
        step += 1;
        sock.write(Buffer.from(followUpText, 'ascii'));
        return;
      }
      if (step >= packets.length) {
        finish('OK');
      }
    });

    sock.on('timeout', () => finish('TIMEOUT'));
    sock.on('error', (err) => finish('ERROR', { errorCode: err.code, errorMessage: err.message }));
    sock.on('end', () => finish(received.length > 0 ? 'OK' : 'CLOSED'));
  });
}

/**
 * Determine whether an observed Oracle release banner is vulnerable to Dec 15, 2026 CSPU CVEs.
 */
function isBannerVulnerableDec2026(versionStr) {
  if (!versionStr) return null;
  const m = /(\d{2})\.(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(versionStr);
  if (!m) return null;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = Number(m[3] || 0);
  if (major <= 18) return { vulnerable: true, reason: `EOL Oracle ${major}x (<19.33+Dec2026CSPU)` };
  if (major === 19) {
    if (minor < 33) return { vulnerable: true, reason: `Oracle 19.${minor} < 19.33+Dec2026CSPU` };
    if (!/dec.?2026|cspu/i.test(versionStr)) {
      return { vulnerable: true, reason: `Bare Oracle 19.${minor} without verified Dec 2026 CSPU overlay` };
    }
    return { vulnerable: false, reason: '19.33+Dec2026CSPU verified' };
  }
  if (major === 21) {
    if (minor < 24 || !/dec.?2026|cspu/i.test(versionStr)) {
      return { vulnerable: true, reason: `Oracle 21.${minor} < 21.24+Dec2026CSPU` };
    }
    return { vulnerable: false, reason: '21.24+Dec2026CSPU verified' };
  }
  if (major === 23) {
    const ru = `${major}.${minor}.${patch}`;
    if (matrix.compareRuVersion(ru, '23.26.4') < 0) {
      return { vulnerable: true, reason: `Oracle ${ru} < 23.26.4+Dec2026CSPU` };
    }
    if (!/dec.?2026|cspu/i.test(versionStr)) {
      return { vulnerable: true, reason: `Bare Oracle ${ru} without verified Dec 2026 CSPU overlay` };
    }
    return { vulnerable: false, reason: '23.26.4+Dec2026CSPU verified' };
  }
  return { vulnerable: false, reason: `Oracle ${major}.${minor}` };
}

/**
 * Safe, non-destructive Oracle Net TNS, pre-auth ANO/NNE/`ezTLS`, and Oracle24Shell
 * (`CVE-2026-127507`) XDB reachability prober.
 *
 * SAFETY GUARANTEES (Fix #3 & #4 from #391):
 *   - NEVER sends an `Authorization` header (0% chance of triggering `qmhParseAuth` CWE-191).
 *   - NEVER sends `COMMAND=service_register`.
 *   - Sends clean TCP `FIN` strictly before authentication (`authPacketsSent: 0`).
 *   - Uses exact `(CONNECT_DATA=(SERVICE_NAME=<svc>XDB)(PRESENTATION=HTTP)(SESSION=RAW))`.
 *   - Returns `xdbReachability: 'INCONCLUSIVE'` (NEVER false `SAFE`) if service discovery is refused.
 *
 * @param {string} host
 * @param {number} port
 * @param {object} [opts]
 */
export async function probeTnsAndXdbSafe(host, port, opts = {}) {
  const timeoutMs = opts.timeoutMs || DEFAULT_WIRE_TIMEOUT_MS;
  const serviceBase = String(opts.service || 'FREE').replace(/[^A-Za-z0-9_.-]/g, '');
  const xdbService = serviceBase.toUpperCase().endsWith('XDB') ? serviceBase : `${serviceBase}XDB`;
  const safetyTelemetry = {
    authHeadersSent: 0,
    serviceRegisterPacketsSent: 0,
    authPacketsSent: 0,
  };

  // 1. Benign COMMAND=version probe (read-only listener banner check; NEVER service_register)
  const verPkt = buildTnsConnectPacket('(DESCRIPTION=(CONNECT_DATA=(COMMAND=version)))');
  const verExchange = await sendTnsExchange(host, port, [verPkt], { timeoutMs });
  const verText = verExchange.received.map((r) => r.parsed.text).join('\n');
  const vsnMatch =
    /VSNNUM=(\d+)/i.exec(verText) ||
    /Version\s+(\d+\.\d+\.\d+\.\d+\.\d+)/i.exec(verText) ||
    /Oracle[^/\r\n]*(\d{2}\.\d+(?:\.\d+)?)/i.exec(verText);

  let advertisedVersion = null;
  if (vsnMatch) {
    if (/^\d{8,10}$/.test(vsnMatch[1])) {
      // Decode Oracle hex-packed VSNNUM (e.g. 0x13200000 -> 19.32.0.0.0)
      const n = Number(vsnMatch[1]);
      advertisedVersion = `${(n >>> 24) & 0xff}.${(n >>> 20) & 0xf}${(n >>> 16) & 0xf}.${(n >>> 12) & 0xf}.${(n >>> 8) & 0xf}`;
    } else {
      advertisedVersion = vsnMatch[1];
    }
  }

  // 2. Non-destructive Oracle24Shell XDB dispatcher probe with exact (PRESENTATION=HTTP)(SESSION=RAW)
  //    followed by a clean HEAD / with ZERO Authorization header!
  const xdbConnect = buildTnsConnectPacket(
    `(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=${xdbService})(PRESENTATION=HTTP)(SESSION=RAW)))`
  );
  const benignHead = `HEAD / HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`;
  const xdbExchange = await sendTnsExchange(host, port, [xdbConnect], {
    timeoutMs,
    followUpText: benignHead,
  });

  let xdbReachability = 'INCONCLUSIVE';
  let xdbServerHeader = null;
  const firstXdb = xdbExchange.received[0]?.parsed;
  if (firstXdb?.type === TNS_PACKET_TYPES.ACCEPT || firstXdb?.type === TNS_PACKET_TYPES.REDIRECT) {
    xdbReachability = 'REACHABLE';
    const rawAll = xdbExchange.received.map((r) => r.raw.toString('latin1')).join('\n');
    const srvM = /Server:\s*([^\r\n]+)/i.exec(rawAll);
    if (srvM) {
      xdbServerHeader = srvM[1].trim();
      if (!advertisedVersion) {
        const vm = /(\d{2}\.\d+(?:\.\d+)?(?:\.\d+)?)/.exec(xdbServerHeader);
        if (vm) advertisedVersion = vm[1];
      }
    }
  } else if (firstXdb?.type === TNS_PACKET_TYPES.REFUSE) {
    // Fix #3: Never claim false SAFE when listener blocks service discovery (e.g. TNS-12514)
    xdbReachability = 'INCONCLUSIVE';
  }

  // 3. Pre-auth ANO/NA supervisor capability probe (0xDEADBEAF) over plaintext TCP :1521
  let anoResult = { probed: false, acceptsPlaintext: false, negotiatesEzTls: false, negotiatesDhNne: false };
  if (opts.probeAno !== false) {
    const sqlConnect = buildTnsConnectPacket(
      `(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=${serviceBase})))`
    );
    const anoPkt = buildTnsAnoProbePacket();
    const anoExchange = await sendTnsExchange(host, port, [sqlConnect, anoPkt], { timeoutMs });
    anoResult.probed = true;
    const second = anoExchange.received[1];
    if (second) {
      const rawHex = second.raw.toString('hex');
      const rawTxt = second.raw.toString('latin1');
      if (rawHex.includes('deadbeaf')) {
        if (/EZTLS/i.test(rawTxt) || second.raw.includes(Buffer.from([0x00, 0x01, 0x16]))) {
          anoResult.negotiatesEzTls = true;
        }
        if (/NO_ENCRYPTION|PLAINTEXT/i.test(rawTxt) || second.raw.includes(Buffer.from([0x00, 0x01, 0x00]))) {
          anoResult.acceptsPlaintext = true;
        }
        if (/AES256|DH_NNE/i.test(rawTxt) || second.raw.includes(Buffer.from([0x00, 0x01, 0x11]))) {
          anoResult.negotiatesDhNne = true;
        }
      }
    }
  }

  const findings = [];
  const loc = `${host}:${port}`;

  if (advertisedVersion || anoResult.acceptsPlaintext) {
    findings.push(
      makeFinding({
        ruleId: 'WIRE-001',
        severity: 'CRITICAL',
        title: 'Plaintext TNS Listener Exposes Release Banner or Unencrypted ANO/NA',
        location: loc,
        evidence: `advertisedVersion=${advertisedVersion || 'hidden'}, acceptsPlaintext=${anoResult.acceptsPlaintext}, negotiatesDhNne=${anoResult.negotiatesDhNne}.`,
        cves: ['CVE-2026-71100'],
        frameworks: ['CIS-ORACLE-26AI-1.0.0', 'NSA-CNSA-2.0', 'EU-DORA'],
        remediation:
          'Disable plaintext TCP port 1521, enforce TCPS TLS 1.3 ML-KEM (:2484), set SEC_RETURN_SERVER_RELEASE_BANNER=FALSE and ADMIN_RESTRICTIONS_LISTENER=ON.',
      })
    );
  }

  if (anoResult.negotiatesEzTls) {
    findings.push(
      makeFinding({
        ruleId: 'EZTLS-002',
        severity: 'HIGH',
        title: 'TCP-NNE ezTLS Negotiated Over Port 1521 (Zero Server PKI Auth & Ignored TLS_CIPHER_SUITES)',
        location: loc,
        evidence:
          'Pre-auth ANO/NA supervisor probe negotiated EZTLS over TCP. Oracle docs confirm TLS_CIPHER_SUITES is ignored for NNE-ezTLS and neither server nor client is authenticated with PKI certificates.',
        frameworks: ['NSA-CNSA-2.0', 'DISA-STIG-ORACLE', 'CIS-ORACLE-26AI-1.0.0'],
        remediation:
          'Migrate from TCP NNE-ezTLS to explicit TCPS TLS 1.3 with WALLET_ROOT PKI certificates and TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem).',
      })
    );
  }

  const vulnCheck = isBannerVulnerableDec2026(advertisedVersion || xdbServerHeader);
  if (xdbReachability === 'REACHABLE' && (!vulnCheck || vulnCheck.vulnerable)) {
    findings.push(
      makeFinding({
        ruleId: 'XDB-001',
        severity: 'CRITICAL',
        title: 'CVE-2026-127507 (Oracle24Shell) XDB PRESENTATION=HTTP Dispatcher Reachable via TNS',
        location: loc,
        evidence: `Non-destructive TNS CONNECT to (SERVICE_NAME=${xdbService})(PRESENTATION=HTTP)(SESSION=RAW) ACCEPTED (header=${xdbServerHeader || 'none'}, version=${advertisedVersion || 'unknown'}, check=${vulnCheck?.reason || 'unverified-patch'}). Zero Authorization header sent.`,
        cves: ['CVE-2026-127507'],
        frameworks: ['EU-NIS2', 'EU-CRA-2027', 'CIS-ORACLE-26AI-1.0.0'],
        remediation:
          'Immediately apply Oracle December 15, 2026 CSPU (19.33+Dec2026CSPU, 21.24+Dec2026CSPU, or 23.26.4+Dec2026CSPU) and disable XDB HTTP/HTTPS dispatchers via DBMS_XDB_CONFIG.SETHTTPPORT(0) and ALTER SYSTEM RESET DISPATCHERS.',
      })
    );
  }

  return {
    host,
    port,
    serviceTested: serviceBase,
    xdbServiceTested: xdbService,
    advertisedVersion,
    xdbReachability,
    xdbServerHeader,
    anoNegotiation: anoResult,
    safetyTelemetry,
    findings,
  };
}

function httpRequestOnce(urlStr, { method = 'GET', headers = {}, body = null, timeoutMs = DEFAULT_WIRE_TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    let parsed;
    try {
      parsed = new URL(urlStr);
    } catch (err) {
      resolve({ ok: false, error: err.message });
      return;
    }
    const mod = parsed.protocol === 'https:' ? https : http;
    const req = mod.request(
      parsed,
      {
        method,
        headers,
        timeout: timeoutMs,
        ...(parsed.protocol === 'https:' ? { rejectUnauthorized: false } : {}),
      },
      (res) => {
        const chunks = [];
        let bytes = 0;
        res.on('data', (c) => {
          if (bytes < 32768) {
            chunks.push(c);
            bytes += c.length;
          }
        });
        res.on('end', () => {
          resolve({
            ok: true,
            statusCode: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('timeout', () => {
      req.destroy();
      resolve({ ok: false, error: 'TIMEOUT' });
    });
    req.on('error', (err) => resolve({ ok: false, error: err.message }));
    if (body) req.write(body);
    req.end();
  });
}

function isVulnerableApexVersion(verStr) {
  const m = /(\d+)\.(\d+)\.(\d+)/.exec(String(verStr || ''));
  if (!m) return false;
  const [maj, min, pat] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (maj === 24 && min === 1 && pat <= 21) return true;
  if (maj === 24 && min === 2 && pat <= 20) return true;
  if (maj === 26 && min === 1 && pat <= 4) return true;
  return false;
}

/**
 * Read-only HTTP/HTTPS prober for Oracle APEX (`CVE-2026-101521`), ORDS 26.3
 * (`CVE-2026-114857`), and Private Agent Factory / ORDS MCP OAuth 2.0 fail-closed enforcement.
 *
 * @param {string} baseUrl
 * @param {object} [opts]
 */
export async function probeOrdsApexMcp(baseUrl, opts = {}) {
  const timeoutMs = opts.timeoutMs || DEFAULT_WIRE_TIMEOUT_MS;
  const cleanBase = String(baseUrl || '').replace(/\/+$/, '');
  const findings = [];

  // 1. APEX version asset check (benign static text GET)
  const apexResp = await httpRequestOnce(`${cleanBase}/i/apex_version.txt`, { method: 'GET', timeoutMs });
  let apexVersion = null;
  if (apexResp.ok && apexResp.statusCode === 200) {
    const m = /(\d{2}\.\d+\.\d+)/.exec(apexResp.body);
    if (m) apexVersion = m[1];
    if (apexVersion && isVulnerableApexVersion(apexVersion)) {
      findings.push(
        makeFinding({
          ruleId: 'WIRE-007',
          severity: 'CRITICAL',
          title: `CVE-2026-101521 Vulnerable Oracle APEX ${apexVersion} Detected Over HTTP(S)`,
          location: `${cleanBase}/i/apex_version.txt`,
          evidence: `APEX version ${apexVersion} falls in unpatched CVE-2026-101521 (CVSS 9.8) range (24.1.0-24.1.21, 24.2.0-24.2.20, 26.1.0-26.1.4).`,
          cves: ['CVE-2026-101521'],
          frameworks: ['EU-NIS2', 'EU-CRA-2027'],
          remediation: 'Apply the October 2026+ Oracle APEX Patch Set Exception (PSE) immediately.',
        })
      );
    }
  }

  // 2. ORDS root OPTIONS/GET CORS, HSTS & legacy PL/SQL gateway header check (zero procedure calls)
  const ordsResp = await httpRequestOnce(`${cleanBase}/ords/`, {
    method: 'OPTIONS',
    headers: { Origin: 'https://untrusted-audit-probe.invalid' },
    timeoutMs,
  });
  let wildcardCors = false;
  let missingHsts = false;
  let legacyGatewayIndicator = false;
  if (ordsResp.ok) {
    const acao = String(ordsResp.headers['access-control-allow-origin'] || '');
    wildcardCors = acao === '*' || acao === 'https://untrusted-audit-probe.invalid';
    missingHsts = cleanBase.startsWith('https://') && !ordsResp.headers['strict-transport-security'];
    const gwHdr = String(ordsResp.headers['x-ords-plsql-gateway'] || ordsResp.headers['x-apex-status'] || '');
    legacyGatewayIndicator = /direct|enabled|plsql/i.test(gwHdr);
    if (wildcardCors || legacyGatewayIndicator || missingHsts) {
      findings.push(
        makeFinding({
          ruleId: 'WIRE-008',
          severity: legacyGatewayIndicator || wildcardCors ? 'CRITICAL' : 'HIGH',
          title: 'ORDS PL/SQL Gateway Exposure, Permissive CORS, or Missing HSTS',
          location: `${cleanBase}/ords/`,
          evidence: `wildcardCors=${wildcardCors}, legacyGatewayIndicator=${legacyGatewayIndicator}, missingHsts=${missingHsts}.`,
          cves: ['CVE-2026-114857'],
          frameworks: ['OWASP-AGENTIC-2026', 'EU-DORA'],
          remediation:
            'Set plsql.gateway.mode=disabled in ORDS settings.xml, pin security.externalSessionTrustedOrigins to explicit domains, and enable Strict-Transport-Security.',
        })
      );
    }
  }

  // 3. MCP RFC 9728 OAuth Protected Resource metadata & unauthenticated tools/list fail-closed check
  const mcpPath = opts.mcpPath || '/ords/mcp';
  const wellKnown = await httpRequestOnce(`${cleanBase}/.well-known/oauth-protected-resource`, {
    method: 'GET',
    timeoutMs,
  });
  const mcpProbe = await httpRequestOnce(`${cleanBase}${mcpPath}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    timeoutMs,
  });

  const hasRfc9728Metadata = Boolean(wellKnown.ok && wellKnown.statusCode === 200);
  const mcpUnauthAllowed = Boolean(mcpProbe.ok && mcpProbe.statusCode >= 200 && mcpProbe.statusCode < 300);
  const mcpBearerChallenge = Boolean(
    mcpProbe.ok &&
      mcpProbe.statusCode === 401 &&
      /bearer/i.test(String(mcpProbe.headers['www-authenticate'] || ''))
  );

  if (mcpUnauthAllowed || (mcpProbe.ok && mcpProbe.statusCode !== 404 && !mcpBearerChallenge)) {
    findings.push(
      makeFinding({
        ruleId: 'WIRE-009',
        severity: 'CRITICAL',
        title: 'Oracle MCP / Private Agent Factory Endpoint Fails Open Without OAuth 2.0 Bearer Gate',
        location: `${cleanBase}${mcpPath}`,
        evidence: `Unauthenticated POST tools/list returned HTTP ${mcpProbe.statusCode} (www-authenticate=${mcpProbe.headers['www-authenticate'] || 'missing'}, rfc9728Metadata=${hasRfc9728Metadata}).`,
        frameworks: ['OWASP-AGENTIC-2026', 'EU-DORA'],
        remediation:
          'Enforce OAuth 2.0 Bearer authentication (HTTP 401 WWW-Authenticate: Bearer) with RFC 9728 /.well-known/oauth-protected-resource metadata and Oracle Deep Data Security end-user identity propagation.',
      })
    );
  }

  return {
    baseUrl: cleanBase,
    apex: { version: apexVersion, statusCode: apexResp.statusCode || null },
    ords: {
      statusCode: ordsResp.statusCode || null,
      wildcardCors,
      missingHsts,
      legacyGatewayIndicator,
    },
    mcp: {
      endpoint: `${cleanBase}${mcpPath}`,
      hasRfc9728Metadata,
      statusCode: mcpProbe.statusCode || null,
      mcpBearerChallenge,
      mcpUnauthAllowed,
    },
    findings,
  };
}

/**
 * Parse target string (`host:port` or `https://host:port/path`).
 */
export function parseProbeTarget(targetSpec) {
  const raw = String(targetSpec || '').trim();
  if (/^https?:\/\//i.test(raw)) {
    const u = new URL(raw);
    return {
      kind: 'http',
      url: raw,
      host: u.hostname,
      port: Number(u.port || (u.protocol === 'https:' ? 443 : 80)),
      isTls: u.protocol === 'https:',
    };
  }
  const m = /^(\[[^\]]+\]|[^:]+):(\d+)$/.exec(raw);
  if (!m) {
    throw new Error(`Invalid probe target "${raw}". Expected host:port or http(s)://url.`);
  }
  const host = m[1].replace(/^\[|\]$/g, '');
  const port = Number(m[2]);
  if (port < 1 || port > 65535) {
    throw new Error(`Invalid TCP port "${port}" in target "${raw}".`);
  }
  return {
    kind: 'tcp',
    host,
    port,
    isTls: port === 2484 || port === 443 || port === 8443,
  };
}

/**
 * High-level orchestrator for `syzygy-oracle-hardening probe`.
 * Returns canonical v3.0 URI envelope (`https://syzygy-pqc.dev/schemas/oracle-shield-v3/probe`).
 *
 * @param {string|string[]} targetInput
 * @param {object} [opts]
 */
export async function runLiveWireProbe(targetInput, opts = {}) {
  const targetList = Array.isArray(targetInput) ? targetInput : [targetInput];
  enforceTargetCap(targetList, opts.maxTargets ?? WIRE_PROBER_MAX_TARGETS);

  const timeoutMs = Number(opts.timeoutMs || DEFAULT_WIRE_TIMEOUT_MS);
  const rateMs = Number(opts.rateMs ?? DEFAULT_WIRE_RATE_MS);

  const results = [];
  const findings = [];
  const warnings = [];

  for (let i = 0; i < targetList.length; i += 1) {
    const spec = parseProbeTarget(targetList[i]);
    const entry = {
      target: targetList[i],
      parsed: spec,
      probedAt: new Date().toISOString(),
      tlsPqc: null,
      mtuBlackhole: null,
      tnsXdb: null,
      httpEndpoints: null,
    };

    const runTls = opts.tlsPqc ?? (spec.isTls || Boolean(opts.mtu));
    const runMtu = Boolean(opts.mtu);
    const runTns = opts.tns ?? opts.xdbSafe ?? (spec.kind === 'tcp' && !spec.isTls);
    const runHttp = Boolean(opts.ordsMcp) || spec.kind === 'http';

    if (runTls) {
      entry.tlsPqc = await probeTlsPqcHrr(spec.host, spec.port, {
        timeoutMs,
        rateMs: Math.min(rateMs, 50),
        requireMtls: Boolean(opts.requireMtls),
        requireMlDsa87: Boolean(opts.requireMlDsa87),
      });
      findings.push(...entry.tlsPqc.findings);
    }

    if (runMtu) {
      entry.mtuBlackhole = await probeMtuBlackhole(spec.host, spec.port, { timeoutMs });
      findings.push(...entry.mtuBlackhole.findings);
    }

    if (runTns) {
      entry.tnsXdb = await probeTnsAndXdbSafe(spec.host, spec.port, {
        timeoutMs,
        service: opts.service,
        probeAno: opts.probeAno !== false,
      });
      findings.push(...entry.tnsXdb.findings);
      if (entry.tnsXdb.xdbReachability === 'INCONCLUSIVE') {
        warnings.push(
          `XDB probe on ${spec.host}:${spec.port} returned INCONCLUSIVE (listener refused service ${entry.tnsXdb.xdbServiceTested}); supply --service <SID> or verify via static audit.`
        );
      }
    }

    if (runHttp) {
      const url = typeof opts.ordsMcp === 'string' ? opts.ordsMcp : spec.url;
      if (url) {
        entry.httpEndpoints = await probeOrdsApexMcp(url, { timeoutMs, mcpPath: opts.mcpPath });
        findings.push(...entry.httpEndpoints.findings);
      }
    }

    results.push(entry);
    if (i + 1 < targetList.length && rateMs > 0) await sleep(rateMs);
  }

  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
  }

  const summary = {
    targetsProbed: results.length,
    findingsCount: findings.length,
    bySeverity,
    runtime: { node: process.version, openssl: process.versions.openssl },
    nonDestructiveGuarantee: true,
  };

  return makeEnvelope(
    'probe',
    targetList.length === 1 ? targetList[0] : targetList,
    summary,
    findings,
    { probes: results },
    warnings
  );
}

// =============================================================================
// STATIC / HYBRID RULES CONTRIBUTED BY wireProber.mjs (20 Deterministic Rules)
// Prefixes: PQC-HNDL-001..004, WIRE-001..009, EZTLS-001..003, XDB-001..004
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

function findProbeFinding(ctx, ruleId) {
  for (const e of ctx?.entries || []) {
    const arr = e?.json?.findings || e?.json?.wireProbe?.findings || [];
    if (Array.isArray(arr)) {
      const hit = arr.find((f) => f && f.ruleId === ruleId);
      if (hit) {
        return { file: e?.path || 'live-wire', line: 1, evidence: hit.evidence || hit.title };
      }
    }
  }
  return null;
}

export const WIRE_RULES = Object.freeze([
  // --- PQC-HNDL-001..004 (category: PQC-HNDL-RADAR) ---
  defineRule({
    id: 'PQC-HNDL-001',
    title: 'Oracle Default Classical/Weak Curves Active in TLS_KEY_EXCHANGE_GROUPS',
    category: 'PQC-HNDL-RADAR',
    severity: 'CRITICAL',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'CIS-ORACLE-26AI-1.0.0'],
    pqcImpact: 'ACTIVE_DOWNGRADE_TO_EC_WEAK',
    description:
      'TLS_KEY_EXCHANGE_GROUPS retains classical "ec" or "weak" tokens (Oracle default "(hybrid,ec,weak,ml-kem)"), or TLS_DISABLE_WEAK_EC_CURVES!=TRUE when TLS_KEY_EXCHANGE_GROUPS is unset.',
    remediation:
      'Set TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem) or (ml-kem) in sqlnet.ora and listener.ora (omit deprecated TLS_DISABLE_WEAK_EC_CURVES once TLS_KEY_EXCHANGE_GROUPS is set).',
    evaluate(ctx) {
      for (const e of ctx.entries || []) {
        const kex = /^\s*TLS_KEY_EXCHANGE_GROUPS\s*=\s*([^\r\n]+)/im.exec(e.clean);
        if (kex) {
          if (/\b(ec|weak)\b/i.test(kex[1])) {
            return findMatchInCtx(
              { entries: [e] },
              /^\s*TLS_KEY_EXCHANGE_GROUPS\s*=\s*[^\r\n]*\b(?:ec|weak)\b[^\r\n]*/im
            );
          }
        } else if (e.isSqlnet || e.isListener) {
          const weakEc = /^\s*TLS_DISABLE_WEAK_EC_CURVES\s*=\s*FALSE\b/im.exec(e.clean);
          if (weakEc) {
            return findMatchInCtx({ entries: [e] }, /^\s*TLS_DISABLE_WEAK_EC_CURVES\s*=\s*FALSE\b/im);
          }
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'PQC-HNDL-002',
    title: 'Legacy MES Cryptographic Provider Active on Oracle 19.32+/19.33+ (Silent ML-KEM No-Op)',
    category: 'PQC-HNDL-RADAR',
    severity: 'CRITICAL',
    frameworks: ['NSA-CNSA-2.0', 'DISA-STIG-ORACLE', 'CIS-ORACLE-26AI-1.0.0'],
    pqcImpact: 'MES_PROVIDER_BLOCKS_PQC',
    description:
      'Oracle 19.32+/19.33+ retains the legacy MES cryptographic provider instead of switching to the next-generation OpenSSL 3.5 provider via crypto_provider (19.33+) / set_crypto_provider (19.32), silently disabling ML-KEM and FIPS 140-3.',
    remediation:
      'Convert any pre-19.22 3DES wallets to AES-256 first, then execute crypto_provider (19.33+) / set_crypto_provider (19.32) to activate the next-generation OpenSSL 3.5 provider.',
    evaluate(ctx) {
      const m = findMatchInCtx(
        ctx,
        /\b(?:crypto_provider|CRYPTOGRAPHIC_PROVIDER)\s*[:=]\s*["']?(?:legacy|mes|oracle_mes)["']?/i
      );
      if (m) return m;
      for (const e of ctx.entries || []) {
        const prov = e.json?.database?.cryptoProvider || e.json?.security?.cryptoProvider;
        if (prov && /legacy|mes/i.test(String(prov))) {
          return { file: e.path, line: 1, evidence: `cryptoProvider=${prov} (next-gen OpenSSL 3.5 required)` };
        }
      }
      return null;
    },
  }),

  defineRule({
    id: 'PQC-HNDL-003',
    title: 'Deprecated SSL_ALLOW_WEAK_DN_MATCH=TRUE Weakening 26ai Dual Listener+Server DN Validation',
    category: 'PQC-HNDL-RADAR',
    severity: 'HIGH',
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'NSA-CNSA-2.0'],
    pqcImpact: 'MITM_DN_MATCH_BYPASS',
    description:
      'SSL_ALLOW_WEAK_DN_MATCH=TRUE disables Oracle 26ai strict listener+server certificate DN/SAN validation and restores legacy partial SERVICE_NAME matching.',
    remediation:
      'Remove SSL_ALLOW_WEAK_DN_MATCH (or set FALSE) and enforce SSL_SERVER_DN_MATCH=YES with properly SAN-scoped listener and server certificates.',
    evaluate(ctx) {
      return findMatchInCtx(ctx, /^\s*SSL_ALLOW_WEAK_DN_MATCH\s*=\s*(?:TRUE|YES|ON)\b/im);
    },
  }),

  defineRule({
    id: 'PQC-HNDL-004',
    title: 'Mosca Harvest-Now-Decrypt-Later (HNDL) Exposure Deficit (X + Y > Z)',
    category: 'PQC-HNDL-RADAR',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'EU-CRA-2027'],
    pqcImpact: 'MOSCA_HNDL_DEFICIT_POSITIVE',
    description:
      'Quantitative Mosca Theorem evaluation (X + Y > Z) indicates data confidentiality shelf-life plus migration horizon exceeds the post-quantum CRQC horizon on one or more planes.',
    remediation:
      'Prioritize ML-KEM-1024 TLS 1.3 cutover (or LEGACY-AIRBAG bridge for 11g–21c) and AES-256 online TDE rekey before the computed mandatory cutover date.',
    evaluate(ctx) {
      for (const e of ctx.entries || []) {
        const mosca = e.json?.moscaHndl || e.json?.summary?.moscaHndl;
        if (mosca && Number(mosca.maxDeltaYears) > 0) {
          return {
            file: e.path,
            line: 1,
            evidence: `Mosca HNDL deficit Delta=${mosca.maxDeltaYears}y > 0 (risk=${mosca.overallRisk}, cutover=${mosca.mandatoryCutoverDate})`,
          };
        }
      }
      return null;
    },
  }),

  // --- WIRE-001..009 (category: WIRE-TRUST-PROBER) ---
  defineRule({
    id: 'WIRE-001',
    title: 'Live Plaintext TNS Port 1521 Banner Leak or Unencrypted ANO/NA Accepted',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    cves: ['CVE-2026-71100'],
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'NSA-CNSA-2.0', 'EU-DORA'],
    pqcImpact: 'PLAINTEXT_WIRE_EXPOSURE',
    description:
      'Live wire probe confirmed plaintext TCP :1521 leaks VSNNUM release metadata or accepts unencrypted ANO/NA sessions.',
    remediation:
      'Disable plaintext TCP :1521, enforce TCPS TLS 1.3 ML-KEM (:2484), and set SEC_RETURN_SERVER_RELEASE_BANNER=FALSE.',
    evaluate(ctx) {
      return findProbeFinding(ctx, 'WIRE-001');
    },
  }),

  defineRule({
    id: 'WIRE-002',
    title: 'Live Wire Endpoint Rejects TLS 1.3 ML-KEM NamedGroups (0x11ED / 0x11EC)',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    frameworks: ['NSA-CNSA-2.0', 'EU-DORA', 'EU-NIS2'],
    pqcImpact: 'HNDL_NO_LIVE_ML_KEM',
    description:
      'Live RFC 8446 empty-key_share HRR probe verified the endpoint does not negotiate SecP384r1MLKEM1024 (0x11ED) or X25519MLKEM768 (0x11EC).',
    remediation:
      'Reload listener with TLS_VERSION=(1.3) and TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem) on the next-gen OpenSSL 3.5 provider.',
    evaluate(ctx) {
      return findProbeFinding(ctx, 'WIRE-002');
    },
  }),

  defineRule({
    id: 'WIRE-003',
    title: 'Live Wire CNSA 2.0 Preference Inversion (ML-KEM-768 Chosen Over ML-KEM-1024)',
    category: 'WIRE-TRUST-PROBER',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0'],
    pqcImpact: 'BELOW_CNSA20_LEVEL5',
    description:
      'Live ordered HRR probe [0x11ED, 0x11EC, 0x001D] selected ML-KEM-768 or classical ahead of CNSA 2.0 Level 5 SecP384r1MLKEM1024.',
    remediation: 'Configure server TLS group preference order to prioritize SecP384r1MLKEM1024 (0x11ED).',
    evaluate(ctx) {
      return findProbeFinding(ctx, 'WIRE-003');
    },
  }),

  defineRule({
    id: 'WIRE-004',
    title: 'Live Wire Endpoint Accepts Active Classical or TLS 1.2 Downgrade',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    frameworks: ['NSA-CNSA-2.0', 'PCI-DSS-4.0', 'EU-DORA'],
    pqcImpact: 'ACTIVE_DOWNGRADE_ACCEPTED',
    description:
      'Live wire probe succeeded with classical-only ECDHE or TLS 1.2 ClientHello, allowing an active MITM to strip ML-KEM.',
    remediation: 'Strip ec/weak from TLS_KEY_EXCHANGE_GROUPS and enforce TLS_VERSION=(1.3) exclusively.',
    evaluate(ctx) {
      return findProbeFinding(ctx, 'WIRE-004');
    },
  }),

  defineRule({
    id: 'WIRE-005',
    title: '2-Segment MSS ML-KEM-1024 ClientHello Middlebox Blackhole or Strip Detected',
    category: 'WIRE-TRUST-PROBER',
    severity: 'HIGH',
    frameworks: ['EU-DORA', 'EU-NIS2', 'NSA-CNSA-2.0'],
    pqcImpact: 'MIDDLEBOX_MSS_BLACKHOLE',
    description:
      'Live 2-segment (~2,050 B split at 1,400 B) SecP384r1MLKEM1024 ClientHello suffered timeout, TCP RST, or PQC extension stripping in transit.',
    remediation: 'Upgrade middlebox/firewall/LB TLS DPI parsers to support multi-segment TLS 1.3 ML-KEM-1024 ClientHello packets.',
    evaluate(ctx) {
      return findProbeFinding(ctx, 'WIRE-005');
    },
  }),

  defineRule({
    id: 'WIRE-006',
    title: 'Live TCPS Leaf Certificate Weakness or Missing mTLS Enforcement',
    category: 'WIRE-TRUST-PROBER',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'DISA-STIG-ORACLE'],
    pqcImpact: 'WEAK_CERT_OR_NO_MTLS',
    description:
      'Live TCPS probe observed weak certificate parameters (SHA-1/MD5/RSA<2048/missing ML-DSA-87) or missing mTLS CertificateRequest.',
    remediation: 'Enforce TLS_CLIENT_AUTHENTICATION=TRUE and provision strong CA-issued or FIPS 204 ML-DSA-87 wallet certificates.',
    evaluate(ctx) {
      return findProbeFinding(ctx, 'WIRE-006');
    },
  }),

  defineRule({
    id: 'WIRE-007',
    title: 'CVE-2026-101521 Vulnerable Oracle APEX Version Exposed Over HTTP(S)',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    cves: ['CVE-2026-101521'],
    frameworks: ['EU-NIS2', 'EU-CRA-2027'],
    description:
      'Oracle APEX instance matches unpatched CVE-2026-101521 (CVSS 9.8 unauthenticated takeover) version range (24.1.0-24.1.21, 24.2.0-24.2.20, 26.1.0-26.1.4).',
    remediation: 'Apply the October 2026+ Oracle APEX Patch Set Exception (PSE) immediately.',
    evaluate(ctx) {
      const live = findProbeFinding(ctx, 'WIRE-007');
      if (live) return live;
      return findMatchInCtx(
        ctx,
        /\bapex[_ -]?version["'\s:=]+(?:24\.1\.(?:[0-9]|1\d|2[01])|24\.2\.(?:[0-9]|1\d|20)|26\.1\.[0-4])\b/i
      );
    },
  }),

  defineRule({
    id: 'WIRE-008',
    title: 'CVE-2026-114857 ORDS Legacy PL/SQL Gateway, Wildcard CORS, or Missing HSTS',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    cves: ['CVE-2026-114857'],
    frameworks: ['OWASP-AGENTIC-2026', 'EU-DORA'],
    description:
      'ORDS endpoint exposes legacy PL/SQL gateway routing, wildcard CORS (*), or lacks HSTS.',
    remediation:
      'Set plsql.gateway.mode=disabled, restrict security.externalSessionTrustedOrigins, and enforce HTTPS HSTS.',
    evaluate(ctx) {
      return findProbeFinding(ctx, 'WIRE-008');
    },
  }),

  defineRule({
    id: 'WIRE-009',
    title: 'Oracle MCP / Private Agent Factory Endpoint Missing OAuth 2.0 Bearer Gate',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    frameworks: ['OWASP-AGENTIC-2026', 'EU-DORA'],
    description:
      'Live MCP probe succeeded without credentials or lacked RFC 9728 OAuth 2.0 Bearer enforcement (HTTP 401 WWW-Authenticate: Bearer).',
    remediation:
      'Enforce OAuth 2.0 Bearer validation and RFC 9728 metadata on all ORDS/Private Agent Factory MCP endpoints.',
    evaluate(ctx) {
      return findProbeFinding(ctx, 'WIRE-009');
    },
  }),

  // --- EZTLS-001..003 (category: WIRE-TRUST-PROBER) ---
  defineRule({
    id: 'EZTLS-001',
    title: 'TCPS ezTLS Enabled (Zero Server/Client PKI Certificate Authentication)',
    category: 'WIRE-TRUST-PROBER',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'CIS-ORACLE-26AI-1.0.0', 'PCI-DSS-4.0'],
    pqcImpact: 'NO_PKI_SERVER_AUTH',
    description:
      'TCPS ezTLS (EZTLS=TRUE or ephemeral self-signed in-memory server certificate) encrypts traffic and binds post-auth session keys, but provides NO PKI authentication of server or client certificates.',
    remediation:
      'Disable EZTLS=TRUE and deploy CA-signed WALLET_ROOT certificates with SSL_SERVER_DN_MATCH=YES and TLS_CLIENT_AUTHENTICATION=TRUE.',
    evaluate(ctx) {
      const live = findProbeFinding(ctx, 'EZTLS-001');
      if (live) return live;
      return findMatchInCtx(ctx, /^\s*EZTLS\s*=\s*(?:TRUE|YES|ON)\b/im);
    },
  }),

  defineRule({
    id: 'EZTLS-002',
    title: 'TCP-NNE ezTLS Active (TLS_CIPHER_SUITES Silently Ignored & Zero PKI Auth)',
    category: 'WIRE-TRUST-PROBER',
    severity: 'HIGH',
    frameworks: ['NSA-CNSA-2.0', 'DISA-STIG-ORACLE', 'CIS-ORACLE-26AI-1.0.0'],
    pqcImpact: 'EZTLS_CIPHER_CONTROL_IGNORED',
    description:
      'SQLNET.ENCRYPTION_TYPES_SERVER/CLIENT includes EZTLS over TCP :1521. Oracle docs confirm TLS_CIPHER_SUITES does not govern NNE-ezTLS and PKI certificate auth is absent.',
    remediation:
      'Migrate from TCP NNE-ezTLS to explicit TCPS TLS 1.3 with WALLET_ROOT certificates and TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem).',
    evaluate(ctx) {
      const live = findProbeFinding(ctx, 'EZTLS-002');
      if (live) return live;
      return findMatchInCtx(ctx, /SQLNET\.ENCRYPTION_TYPES_(?:SERVER|CLIENT)\s*=\s*[^\r\n]*\bEZTLS\b/i);
    },
  }),

  defineRule({
    id: 'EZTLS-003',
    title: 'ezTLS Configured on Regulated Strict-mTLS / CNSA 2.0 Topology',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    frameworks: ['NSA-CNSA-2.0', 'DISA-STIG-ORACLE', 'EU-DORA'],
    pqcImpact: 'REGULATED_MTLS_VIOLATION',
    description:
      'Walletless ezTLS is strictly prohibited on CNSA 2.0, sovereign HSM, or mandatory-mTLS regulated deployments.',
    remediation:
      'Remove EZTLS from sqlnet.ora/listener.ora and enforce PKI-backed mTLS with TLS_VERSION=(1.3) and TLS_KEY_EXCHANGE_GROUPS=(hybrid,ml-kem).',
    evaluate(ctx) {
      if (
        ctx.topology !== 'hybrid-scif-hsm' &&
        ctx.topology !== 'oci-autonomous' &&
        ctx.pqcMode !== 'pure-ml-kem'
      ) {
        return null;
      }
      return findMatchInCtx(ctx, /\bEZTLS\b/i);
    },
  }),

  // --- XDB-001..004 (category: WIRE-TRUST-PROBER) ---
  defineRule({
    id: 'XDB-001',
    title: 'CVE-2026-127507 (Oracle24Shell) XDB Pre-Auth RCE Reachable via TNS PRESENTATION=HTTP',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    cves: ['CVE-2026-127507'],
    frameworks: ['EU-NIS2', 'EU-CRA-2027', 'CIS-ORACLE-26AI-1.0.0'],
    description:
      'Non-destructive TNS probe or configuration confirmed Oracle XML DB PRESENTATION=HTTP dispatcher reachability on a build vulnerable to CVE-2026-127507 (CVSS 9.8).',
    remediation:
      'Apply Dec 15, 2026 CSPU (19.33+Dec2026CSPU, 21.24+Dec2026CSPU, or 23.26.4+Dec2026CSPU) and disable XDB HTTP/HTTPS dispatchers.',
    evaluate(ctx) {
      const live = findProbeFinding(ctx, 'XDB-001');
      if (live) return live;
      return findMatchInCtx(ctx, /PRESENTATION\s*=\s*HTTPS?/i);
    },
  }),

  defineRule({
    id: 'XDB-002',
    title: 'CVE-2026-127506 (CVSS 9.9) Oracle Text / XDB Missing Dec 2026 CSPU Overlay',
    category: 'WIRE-TRUST-PROBER',
    severity: 'CRITICAL',
    cves: ['CVE-2026-127506', 'CVE-2026-127508', 'CVE-2026-114819'],
    frameworks: ['EU-NIS2', 'EU-CRA-2027', 'DISA-STIG-ORACLE'],
    description:
      'Database runs bare 19.33 / 23.26.4 or earlier without the December 15, 2026 CSPU overlay, leaving Oracle Text (CVE-2026-127506 CVSS 9.9, CVE-2026-114819) and XDB (CVE-2026-127508) exposed over Oracle Net.',
    remediation:
      'Apply the December 15, 2026 Critical Security Patch Update (19.33+Dec2026CSPU, 21.24+Dec2026CSPU, or 23.26.4+Dec2026CSPU) and restrict CTXSYS / Oracle Text privileges.',
    evaluate(ctx) {
      for (const e of ctx.entries || []) {
        const ru = String(e.json?.database?.releaseUpdate || e.json?.database?.ru || '');
        const cspu = e.json?.database?.dec2026CspuApplied;
        if (ru && (/^(19\.33|23\.26\.4|21\.24)$/.test(ru) && cspu !== true && !/dec2026cspu/i.test(ru))) {
          return {
            file: e.path,
            line: 1,
            evidence: `Bare RU ${ru} detected without verified Dec 2026 CSPU overlay (exposed to CVE-2026-127506 CVSS 9.9)`,
          };
        }
      }
      return findMatchInCtx(
        ctx,
        /\b(?:release_update|oracle_ru|patch_level)["'\s:=]+(?:19\.(?:[0-2]\d|3[0-3])|21\.(?:[01]\d|2[0-4])|23\.26\.[0-4])(?!\s*\+\s*Dec2026CSPU)\b/i
      );
    },
  }),

  defineRule({
    id: 'XDB-003',
    title: 'Static DISPATCHERS Parameter Exposes XDB Service on Public Listener',
    category: 'WIRE-TRUST-PROBER',
    severity: 'HIGH',
    cves: ['CVE-2026-127507'],
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
    description:
      'Initialization parameter DISPATCHERS registers (PROTOCOL=TCP)(SERVICE=<sid>XDB), exposing XML DB pre-auth HTTP/WebDAV parsing via port 1521.',
    remediation:
      'Disable unused XDB dispatchers (`ALTER SYSTEM RESET DISPATCHERS SCOPE=SPFILE;`) and restrict listener ingress.',
    evaluate(ctx) {
      return findMatchInCtx(
        ctx,
        /\bDISPATCHERS\s*=\s*[^\r\n]*\(\s*PROTOCOL\s*=\s*TCP\s*\)[^\r\n]*XDB/i
      );
    },
  }),

  defineRule({
    id: 'XDB-004',
    title: 'Direct XDB HTTP/HTTPS/WebDAV Port Active (DBMS_XDB_CONFIG)',
    category: 'WIRE-TRUST-PROBER',
    severity: 'HIGH',
    cves: ['CVE-2026-127507'],
    frameworks: ['CIS-ORACLE-26AI-1.0.0', 'DISA-STIG-ORACLE'],
    description:
      'Oracle XML DB direct HTTP/HTTPS port (e.g. 8080/5500) is enabled, widening pre-auth attack surface.',
    remediation:
      'Execute EXEC DBMS_XDB_CONFIG.SETHTTPPORT(0); and EXEC DBMS_XDB_CONFIG.SETHTTPSPORT(0); unless explicitly required behind an mTLS reverse proxy.',
    evaluate(ctx) {
      const m = findMatchInCtx(
        ctx,
        /DBMS_XDB_CONFIG\.SETHTTPS?PORT\s*\(\s*[1-9]\d*\s*\)/i
      );
      if (m) return m;
      for (const e of ctx.entries || []) {
        const hp = Number(e.json?.xdb?.httpPort || 0);
        const hsp = Number(e.json?.xdb?.httpsPort || 0);
        if (hp > 0 || hsp > 0) {
          return { file: e.path, line: 1, evidence: `xdb.httpPort=${hp}, xdb.httpsPort=${hsp}` };
        }
      }
      return null;
    },
  }),
]);
