/**
 * @fileoverview 7-Suite Real Node.js Live Loopback Protocol, Binary Trust-Store,
 * Dual-PQC/Merkle Cryptographic, and Polyglot Driver Interop Verification Harness
 * for @syzygy-pqc/oracle-hardening v3.0.0.
 *
 * 100% zero external dependencies — pure Node.js (`node:test`, `node:net`, `node:tls`,
 * `node:http`, `node:crypto`). All listeners bind ephemerally to `127.0.0.1:0` with
 * zero external network calls and complete teardown in `after()`/`finally`.
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';

import {
  TLS_NAMED_GROUPS,
  TNS_PACKET_TYPES,
  enforceTargetCap,
  parseTnsPacket,
  probeTlsPqcHrr,
  probeMtuBlackhole,
  probeTnsAndXdbSafe,
  probeOrdsApexMcp,
  runLiveWireProbe,
} from '../src/wireProber.mjs';
import {
  inspectPkcs12Wallet,
  compileLegacyAirbag,
  compileFips1403WalletMigration,
  scanTrustStores,
} from '../src/airbagTrust.mjs';
import {
  computeMoscaHndlScore,
  signReceipt,
  verifyReceipt,
  createSelectiveDisclosure,
  verifySelectiveDisclosure,
} from '../src/pqcReceipt.mjs';
import {
  scanDriverFileMap,
  scanRepoOracleDrivers,
  evaluatePqcInteropMatrix,
  evaluatePqcInteropMatrixSync,
} from '../src/driverInterop.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, '../src');

const NODE_MAJOR_MINOR = process.versions.node.split('.').map(Number);
const NODE_HAS_OPENSSL35_TLS =
  NODE_MAJOR_MINOR[0] > 22 || (NODE_MAJOR_MINOR[0] === 22 && NODE_MAJOR_MINOR[1] >= 20);

function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve(addr.port);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    if (!server) return resolve();
    server.close(() => resolve());
  });
}

/**
 * Generate a temporary CA + leaf cert pair (or self-signed cert) using host openssl CLI.
 */
function generateCertFixtures(tmpDir) {
  // 1. Self-signed ephemeral-style cert (triggers ezTLS heuristic)
  const selfKey = path.join(tmpDir, 'self.key.pem');
  const selfCert = path.join(tmpDir, 'self.cert.pem');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-384',
      '-keyout',
      selfKey,
      '-out',
      selfCert,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=eztls-ephemeral.oracle.local',
    ],
    { stdio: 'pipe' }
  );

  // 2. Private CA + CA-signed server cert (non-self-signed leaf)
  const caKey = path.join(tmpDir, 'ca.key.pem');
  const caCert = path.join(tmpDir, 'ca.cert.pem');
  const srvKey = path.join(tmpDir, 'srv.key.pem');
  const srvCsr = path.join(tmpDir, 'srv.csr.pem');
  const srvCert = path.join(tmpDir, 'srv.cert.pem');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-384',
      '-keyout',
      caKey,
      '-out',
      caCert,
      '-days',
      '2',
      '-nodes',
      '-subj',
      '/CN=Syzygy Test Enterprise Root CA/O=Syzygy Test PKI',
    ],
    { stdio: 'pipe' }
  );
  execFileSync(
    'openssl',
    [
      'req',
      '-new',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-384',
      '-keyout',
      srvKey,
      '-out',
      srvCsr,
      '-nodes',
      '-subj',
      '/CN=oracle-prod.internal',
    ],
    { stdio: 'pipe' }
  );
  execFileSync(
    'openssl',
    [
      'x509',
      '-req',
      '-in',
      srvCsr,
      '-CA',
      caCert,
      '-CAkey',
      caKey,
      '-CAcreateserial',
      '-out',
      srvCert,
      '-days',
      '1',
    ],
    { stdio: 'pipe' }
  );

  // 3. Synthetic compromised eMudhra root cert for JKS/PKCS#12 CVE-2026-114820 test
  const emKey = path.join(tmpDir, 'emudhra.key.pem');
  const emCert = path.join(tmpDir, 'emudhra.cert.pem');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-keyout',
      emKey,
      '-out',
      emCert,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=emSign Root CA - G1/O=eMudhra Technologies Limited/C=IN',
    ],
    { stdio: 'pipe' }
  );

  return {
    selfKey: fs.readFileSync(selfKey),
    selfCert: fs.readFileSync(selfCert),
    selfKeyPath: selfKey,
    selfCertPath: selfCert,
    caCert: fs.readFileSync(caCert),
    srvKey: fs.readFileSync(srvKey),
    srvCert: fs.readFileSync(srvCert),
    emKeyPath: emKey,
    emCertPath: emCert,
    emCertPem: fs.readFileSync(emCert, 'utf8'),
  };
}

/**
 * Build a minimal binary JKS v2 (`0xFEEDFEED`) keystore buffer containing trustedCertEntry items.
 */
function buildJksV2Buffer(entries) {
  const parts = [];
  const header = Buffer.alloc(12);
  header.writeUInt32BE(0xfeedfeed, 0);
  header.writeUInt32BE(2, 4); // JKS v2
  header.writeUInt32BE(entries.length, 8);
  parts.push(header);

  for (const { alias, der } of entries) {
    const tag = Buffer.alloc(4);
    tag.writeUInt32BE(2, 0); // trustedCertEntry
    const aliasBuf = Buffer.from(alias, 'utf8');
    const aliasLen = Buffer.alloc(2);
    aliasLen.writeUInt16BE(aliasBuf.length, 0);
    const ts = Buffer.alloc(8, 0);
    const typeBuf = Buffer.from('X.509', 'utf8');
    const typeLen = Buffer.alloc(2);
    typeLen.writeUInt16BE(typeBuf.length, 0);
    const derLen = Buffer.alloc(4);
    derLen.writeInt32BE(der.length, 0);
    parts.push(tag, aliasLen, aliasBuf, ts, typeLen, typeBuf, derLen, der);
  }
  // Trailing 20-byte SHA-1 integrity digest placeholder (passwordless reader does not need key)
  parts.push(Buffer.alloc(20, 0xaa));
  return Buffer.concat(parts);
}

/**
 * Build a TNS response packet with standard 8-byte header.
 */
function buildTnsResponsePacket(type, bodyBuf) {
  const payload = Buffer.isBuffer(bodyBuf) ? bodyBuf : Buffer.from(String(bodyBuf), 'ascii');
  const totalLen = 8 + payload.length;
  const pkt = Buffer.alloc(totalLen, 0);
  pkt.writeUInt16BE(totalLen, 0);
  pkt[4] = type;
  payload.copy(pkt, 8);
  return pkt;
}

// =============================================================================
// SUITE 1: TLS 1.3 ML-KEM HRR (0x11ED), Phantom-PQC Downgrade & ezTLS Detection
// =============================================================================
test('Suite 1: Live TLS 1.3 ML-KEM HRR (0x11ED), Phantom-PQC Downgrade, mTLS & ezTLS Detection', async (t) => {
  // Hard invariant from #391 Fix #2: wireProber.mjs MUST NEVER call getEphemeralKeyInfo()
  const wireSource = fs
    .readFileSync(path.join(SRC_DIR, 'wireProber.mjs'), 'utf8')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n]*/g, '');
  assert.doesNotMatch(
    wireSource,
    /\.getEphemeralKeyInfo\s*\(/,
    'wireProber.mjs must NEVER rely on socket.getEphemeralKeyInfo()'
  );

  // Target hard-cap guardrail (1..16)
  assert.throws(() => enforceTargetCap(new Array(17).fill('127.0.0.1:2484'), 16));
  assert.throws(() => enforceTargetCap(['127.0.0.1:2484'], 25));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-loop-s1-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const certs = generateCertFixtures(tmpDir);

  if (NODE_HAS_OPENSSL35_TLS) {
    // 1A. Strict CNSA 2.0 Server: SecP384r1MLKEM1024 only, TLS 1.3 only, mTLS required, CA-signed cert
    const strictServer = tls.createServer(
      {
        key: certs.srvKey,
        cert: certs.srvCert,
        ca: [certs.caCert],
        minVersion: 'TLSv1.3',
        ecdhCurve: 'SecP384r1MLKEM1024',
        requestCert: true,
        rejectUnauthorized: true,
      },
      (s) => s.end()
    );
    const strictPort = await listenServer(strictServer);
    t.after(() => closeServer(strictServer));

    const strictRes = await probeTlsPqcHrr('127.0.0.1', strictPort, {
      rateMs: 0,
      requireMtls: true,
    });
    assert.equal(strictRes.pqcProbes.SecP384r1MLKEM1024.supported, true);
    assert.equal(strictRes.pqcProbes.SecP384r1MLKEM1024.selectedGroup, 'SecP384r1MLKEM1024');
    assert.equal(strictRes.downgradeTests.classicalTls13Accepted, false);
    assert.equal(strictRes.downgradeTests.tls12Accepted, false);
    assert.equal(strictRes.mtlsRequired, true);
    assert.equal(
      strictRes.findings.some((f) => ['WIRE-002', 'WIRE-003', 'WIRE-004', 'EZTLS-001'].includes(f.ruleId)),
      false
    );

    // 1B. Phantom-PQC Downgrade Server: X25519MLKEM768 ahead of SecP384r1MLKEM1024 + classical X25519 + TLS 1.2 allowed
    const phantomServer = tls.createServer(
      {
        key: fs.readFileSync(certs.emKeyPath),
        cert: fs.readFileSync(certs.emCertPath),
        minVersion: 'TLSv1.2',
        ecdhCurve: 'X25519MLKEM768:SecP384r1MLKEM1024:X25519:P-256:P-384',
      },
      (s) => s.end()
    );
    const phantomPort = await listenServer(phantomServer);
    t.after(() => closeServer(phantomServer));

    const phantomRes = await probeTlsPqcHrr('127.0.0.1', phantomPort, { rateMs: 0 });
    assert.equal(phantomRes.pqcProbes.X25519MLKEM768.supported, true);
    assert.equal(phantomRes.orderedPreference.cnsa20PreferenceInversion, true);
    assert.equal(phantomRes.downgradeTests.classicalTls13Accepted, true);
    assert.equal(phantomRes.downgradeTests.tls12Accepted, true);
    assert.ok(phantomRes.findings.some((f) => f.ruleId === 'WIRE-003'));
    assert.ok(phantomRes.findings.some((f) => f.ruleId === 'WIRE-004'));
  }

  // 1C. ezTLS Ephemeral Self-Signed TCPS Server (no mTLS, untrusted self-signed leaf)
  const ezServer = tls.createServer(
    {
      key: certs.selfKey,
      cert: certs.selfCert,
      minVersion: 'TLSv1.3',
      requestCert: false,
    },
    (s) => s.end()
  );
  const ezPort = await listenServer(ezServer);
  t.after(() => closeServer(ezServer));

  const ezRes = await probeTlsPqcHrr('127.0.0.1', ezPort, { rateMs: 0 });
  assert.ok(ezRes.certificate);
  assert.equal(ezRes.certificate.ezTlsEphemeralHeuristic, true);
  assert.ok(ezRes.findings.some((f) => f.ruleId === 'EZTLS-001'));
});

// =============================================================================
// SUITE 2: 2-Segment MSS (1,400 B split) Middlebox Blackhole & Stripper Proxy
// =============================================================================
test('Suite 2: 2-Segment MSS (1,400 B split) Middlebox Blackhole (TCP_RST) & PQC Extension Stripper', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-loop-s2-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const certs = generateCertFixtures(tmpDir);

  // Real TLS 1.3 backend accepting both SecP384r1MLKEM1024 and X25519
  const backend = tls.createServer(
    {
      key: certs.srvKey,
      cert: certs.srvCert,
      minVersion: 'TLSv1.3',
      ...(NODE_HAS_OPENSSL35_TLS ? { ecdhCurve: 'SecP384r1MLKEM1024:X25519MLKEM768:X25519' } : {}),
    },
    (s) => s.end()
  );
  const backendPort = await listenServer(backend);
  t.after(() => closeServer(backend));

  // 2A. Direct healthy path -> PASS
  const healthy = await probeMtuBlackhole('127.0.0.1', backendPort, { splitDelayMs: 5 });
  assert.equal(healthy.verdict, 'PASS');
  assert.equal(healthy.probes.twoSegmentMlKem1024.bytes, 2050);

  // 2B. Middlebox Proxy A: resets any ClientHello spanning > 1,460 B (2 TCP segments)
  const rstProxy = net.createServer((clientSock) => {
    let acc = Buffer.alloc(0);
    let upstream = null;
    clientSock.on('data', (chunk) => {
      acc = Buffer.concat([acc, chunk]);
      // Inspect TLS record length header (bytes 3..4)
      const expectedRecordLen = acc.length >= 5 ? 5 + acc.readUInt16BE(3) : 0;
      if (expectedRecordLen > 1460) {
        // Simulate stale DPI middlebox dropping / resetting multi-segment ML-KEM ClientHello
        clientSock.resetAndDestroy ? clientSock.resetAndDestroy() : clientSock.destroy();
        return;
      }
      if (!upstream) {
        upstream = net.createConnection({ host: '127.0.0.1', port: backendPort });
        upstream.pipe(clientSock);
        upstream.write(acc);
      } else {
        upstream.write(chunk);
      }
    });
    clientSock.on('close', () => upstream?.destroy());
  });
  const rstProxyPort = await listenServer(rstProxy);
  t.after(() => closeServer(rstProxy));

  const rstRes = await probeMtuBlackhole('127.0.0.1', rstProxyPort, {
    timeoutMs: 1200,
    splitDelayMs: 5,
  });
  assert.ok(['TCP_RST', 'BLACKHOLE_TIMEOUT'].includes(rstRes.verdict));
  assert.ok(rstRes.findings.some((f) => f.ruleId === 'WIRE-005'));

  // 2C. Middlebox Proxy B: strips 0x11ED -> 0x001D ONLY on 2-segment (>1460 B) ClientHellos
  if (NODE_HAS_OPENSSL35_TLS) {
    const stripProxy = net.createServer((clientSock) => {
      let acc = Buffer.alloc(0);
      let forwarded = false;
      let upstream = null;
      clientSock.on('data', (chunk) => {
        acc = Buffer.concat([acc, chunk]);
        if (acc.length < 5) return;
        const expectedLen = 5 + acc.readUInt16BE(3);
        if (acc.length < expectedLen) return;
        if (!forwarded) {
          forwarded = true;
          const out = Buffer.from(acc);
          if (expectedLen > 1460) {
            // Rewrite SecP384r1MLKEM1024 (0x11ed) -> x25519 (0x001d) in-flight
            const needle = Buffer.from([0x11, 0xed]);
            const idx = out.indexOf(needle);
            if (idx !== -1) {
              out[idx] = 0x00;
              out[idx + 1] = 0x1d;
            }
          }
          upstream = net.createConnection({ host: '127.0.0.1', port: backendPort });
          upstream.pipe(clientSock);
          upstream.write(out);
        }
      });
      clientSock.on('close', () => upstream?.destroy());
    });
    const stripProxyPort = await listenServer(stripProxy);
    t.after(() => closeServer(stripProxy));

    const stripRes = await probeMtuBlackhole('127.0.0.1', stripProxyPort, { splitDelayMs: 5 });
    assert.equal(stripRes.verdict, 'MIDDLEBOX_PQC_STRIP');
    assert.ok(stripRes.findings.some((f) => f.ruleId === 'WIRE-005'));
  }
});

// =============================================================================
// SUITE 3: Mock TNS / ANO-NNE / Safe Oracle24Shell (CVE-2026-127507) Listener
// =============================================================================
test('Suite 3: Mock TNS / ANO-NNE / Safe Oracle24Shell Listener (Zero Auth Headers, Zero Crash, Honest INCONCLUSIVE)', async (t) => {
  // 3A. Vulnerable mock TNS listener (19.32 banner + XDB PRESENTATION=HTTP + ANO EZTLS/PLAINTEXT)
  const wireAuditCounters = {
    receivedAuthHeaders: 0,
    receivedServiceRegister: 0,
    receivedAuthPackets: 0,
    sawExactXdbSessionRaw: false,
  };

  const vulnTns = net.createServer((sock) => {
    let mode = 'init';
    sock.on('data', (chunk) => {
      const txt = chunk.toString('latin1');
      if (/^Authorization:/im.test(txt)) wireAuditCounters.receivedAuthHeaders += 1;
      if (/service_register/i.test(txt)) wireAuditCounters.receivedServiceRegister += 1;
      if (/AUTH_SESSKEY|O5LOGON|O7LOGON/i.test(txt)) wireAuditCounters.receivedAuthPackets += 1;

      if (mode === 'xdb-http') {
        sock.end('HTTP/1.1 200 OK\r\nServer: Oracle XML DB/23.26.3\r\nContent-Length: 0\r\n\r\n');
        return;
      }

      const pkt = parseTnsPacket(chunk);
      if (pkt.type === TNS_PACKET_TYPES.CONNECT) {
        if (/COMMAND=version/i.test(pkt.text)) {
          sock.end(
            buildTnsResponsePacket(
              TNS_PACKET_TYPES.DATA,
              '(DESCRIPTION=(VSNNUM=320864256)(ERR=0))TNSLSNR Version 19.32.0.0.0'
            )
          );
          return;
        }
        if (/SERVICE_NAME=FREEXDB/i.test(pkt.text) && /PRESENTATION=HTTP/i.test(pkt.text) && /SESSION=RAW/i.test(pkt.text)) {
          wireAuditCounters.sawExactXdbSessionRaw = true;
          mode = 'xdb-http';
          sock.write(buildTnsResponsePacket(TNS_PACKET_TYPES.ACCEPT, Buffer.alloc(24, 0)));
          return;
        }
        if (/SERVICE_NAME=FREE/i.test(pkt.text)) {
          mode = 'ano';
          sock.write(buildTnsResponsePacket(TNS_PACKET_TYPES.ACCEPT, Buffer.alloc(24, 0)));
          return;
        }
      }

      if (mode === 'ano' && chunk.includes(Buffer.from([0xde, 0xad, 0xbe, 0xaf]))) {
        // Reply with ANO supervisor payload advertising EZTLS + NO_ENCRYPTION
        const naReply = Buffer.concat([
          Buffer.from([0x00, 0x00, 0xde, 0xad, 0xbe, 0xaf]),
          Buffer.from('EZTLS NO_ENCRYPTION', 'ascii'),
        ]);
        sock.write(buildTnsResponsePacket(TNS_PACKET_TYPES.DATA, naReply));
      }
    });
  });
  const vulnPort = await listenServer(vulnTns);
  t.after(() => closeServer(vulnTns));

  const vulnRes = await probeTnsAndXdbSafe('127.0.0.1', vulnPort, { service: 'FREE' });
  assert.equal(wireAuditCounters.sawExactXdbSessionRaw, true, 'Must send exact (PRESENTATION=HTTP)(SESSION=RAW)');
  assert.equal(wireAuditCounters.receivedAuthHeaders, 0, 'MUST NEVER send Authorization header');
  assert.equal(wireAuditCounters.receivedServiceRegister, 0, 'MUST NEVER send service_register');
  assert.equal(wireAuditCounters.receivedAuthPackets, 0, 'MUST close TCP before authentication phase');
  assert.equal(vulnRes.safetyTelemetry.authHeadersSent, 0);
  assert.equal(vulnRes.xdbReachability, 'REACHABLE');
  assert.ok(vulnRes.findings.some((f) => f.ruleId === 'WIRE-001'));
  assert.ok(vulnRes.findings.some((f) => f.ruleId === 'XDB-001'));
  assert.ok(vulnRes.findings.some((f) => f.ruleId === 'EZTLS-002'));

  // 3B. Hardened mock TNS listener refusing service discovery -> MUST return INCONCLUSIVE (never false SAFE)
  const hardenedTns = net.createServer((sock) => {
    sock.on('data', () => {
      sock.end(
        buildTnsResponsePacket(
          TNS_PACKET_TYPES.REFUSE,
          '(DESCRIPTION=(ERR=12514)(VSNNUM=0)(ERROR_STACK=(ERROR=(CODE=12514))))'
        )
      );
    });
  });
  const hardenedPort = await listenServer(hardenedTns);
  t.after(() => closeServer(hardenedTns));

  const hardenedRes = await probeTnsAndXdbSafe('127.0.0.1', hardenedPort, { service: 'FREE' });
  assert.equal(hardenedRes.xdbReachability, 'INCONCLUSIVE');
  assert.equal(hardenedRes.findings.some((f) => f.ruleId === 'XDB-001'), false);

  // Also test high-level runLiveWireProbe envelope shape (Lock #1)
  const env = await runLiveWireProbe(`127.0.0.1:${hardenedPort}`, { tns: true, service: 'FREE', rateMs: 0 });
  assert.equal(env.schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/probe');
  assert.ok(env.warnings.some((w) => w.includes('INCONCLUSIVE')));
});

// =============================================================================
// SUITE 4: Mock ORDS 26.3 / APEX 26.x / Private Agent Factory MCP HTTP Server
// =============================================================================
test('Suite 4: Mock ORDS / APEX / MCP HTTP Prober (Exposed vs Hardened Fail-Closed 401 Bearer)', async (t) => {
  // 4A. Exposed HTTP server (vulnerable APEX 26.1.4 + wildcard CORS + legacy ORDS gateway + open MCP)
  const exposedSrv = http.createServer((req, res) => {
    if (req.url === '/i/apex_version.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('Application Express Version:  26.1.4\n');
      return;
    }
    if (req.url === '/ords/') {
      res.writeHead(200, {
        'Access-Control-Allow-Origin': '*',
        'X-ORDS-PLSQL-Gateway': 'proxied',
      });
      res.end('ORDS');
      return;
    }
    if (req.url === '/ords/mcp') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: ['exec_sql'] } }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  const exposedPort = await listenServer(exposedSrv);
  t.after(() => closeServer(exposedSrv));

  const exposedRes = await probeOrdsApexMcp(`http://127.0.0.1:${exposedPort}`);
  assert.equal(exposedRes.apex.version, '26.1.4');
  assert.equal(exposedRes.mcp.mcpUnauthAllowed, true);
  assert.ok(exposedRes.findings.some((f) => f.ruleId === 'WIRE-007'));
  assert.ok(exposedRes.findings.some((f) => f.ruleId === 'WIRE-008'));
  assert.ok(exposedRes.findings.some((f) => f.ruleId === 'WIRE-009'));

  // 4B. Hardened HTTP server (patched APEX 26.1.5 + strict CORS + RFC 9728 + 401 WWW-Authenticate: Bearer)
  const hardenedSrv = http.createServer((req, res) => {
    if (req.url === '/i/apex_version.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('Application Express Version:  26.1.5\n');
      return;
    }
    if (req.url === '/ords/') {
      res.writeHead(200, { 'Access-Control-Allow-Origin': 'https://portal.enterprise.example' });
      res.end('ORDS');
      return;
    }
    if (req.url === '/.well-known/oauth-protected-resource') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ resource: 'https://ords.enterprise.example/ords/mcp', bearer_methods_supported: ['header'] }));
      return;
    }
    if (req.url === '/ords/mcp') {
      res.writeHead(401, {
        'WWW-Authenticate': 'Bearer realm="oracle-mcp", resource_metadata="/.well-known/oauth-protected-resource"',
      });
      res.end('Unauthorized');
      return;
    }
    res.writeHead(404);
    res.end();
  });
  const hardenedPort = await listenServer(hardenedSrv);
  t.after(() => closeServer(hardenedSrv));

  const hardenedRes = await probeOrdsApexMcp(`http://127.0.0.1:${hardenedPort}`);
  assert.equal(hardenedRes.mcp.hasRfc9728Metadata, true);
  assert.equal(hardenedRes.mcp.mcpBearerChallenge, true);
  assert.equal(hardenedRes.findings.length, 0);
});

// =============================================================================
// SUITE 5: Binary 3DES/AES-256 PKCS#12 Wallets, JKS v2 eMudhra CA & LEGACY-AIRBAG
// =============================================================================
test('Suite 5: Real 3DES & AES-256 PKCS#12 Wallets, JKS v2 eMudhra CA, Opt-In Encrypted cacerts & LEGACY-AIRBAG v3', (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-loop-s5-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const certs = generateCertFixtures(tmpDir);

  // 5A. Pre-19.22 3DES PKCS#12 wallet (zero-password ASN.1 detection)
  const p123des = path.join(tmpDir, 'ewallet.p12');
  execFileSync(
    'openssl',
    [
      'pkcs12',
      '-export',
      '-inkey',
      certs.emKeyPath,
      '-in',
      certs.emCertPath,
      '-out',
      p123des,
      '-passout',
      'pass:changeit',
      '-certpbe',
      'PBE-SHA1-3DES',
      '-keypbe',
      'PBE-SHA1-3DES',
      '-macalg',
      'sha1',
    ],
    { stdio: 'pipe' }
  );
  const w3des = inspectPkcs12Wallet(p123des);
  assert.equal(w3des.fips140_3Ready, false);
  assert.match(w3des.containerCipherName, /3DES/i);
  assert.equal(w3des.macDigestName, 'SHA-1');
  assert.ok(w3des.findings.some((f) => f.ruleId === 'WALLET-001'));
  assert.ok(w3des.findings.some((f) => f.ruleId === 'WALLET-002'));

  // 5B. FIPS 140-3 AES-256 PBES2 PKCS#12 wallet
  const p12Aes = path.join(tmpDir, 'aes256.p12');
  execFileSync(
    'openssl',
    [
      'pkcs12',
      '-export',
      '-inkey',
      certs.selfKeyPath,
      '-in',
      certs.selfCertPath,
      '-out',
      p12Aes,
      '-passout',
      'pass:StrongPass2026!',
      '-certpbe',
      'AES-256-CBC',
      '-keypbe',
      'AES-256-CBC',
      '-macalg',
      'sha256',
    ],
    { stdio: 'pipe' }
  );
  const wAes = inspectPkcs12Wallet(p12Aes);
  assert.equal(wAes.fips140_3Ready, true);
  assert.equal(wAes.containerCipherName, 'PBES2-AES-256-CBC');
  assert.equal(wAes.macDigestName, 'SHA-256');
  assert.equal(wAes.findings.length, 0);

  // 5C. Real Binary JKS v2 (`0xFEEDFEED`) with synthetic eMudhra Root CA -> passwordless TRUST-001!
  const emX509 = new crypto.X509Certificate(certs.emCertPem);
  const jksPath = path.join(tmpDir, 'oracle-jdk-cacerts.jks');
  fs.writeFileSync(jksPath, buildJksV2Buffer([{ alias: 'emsignrootcag1', der: emX509.raw }]));
  const jksScan = scanTrustStores(jksPath);
  assert.equal(jksScan.schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/trust-scan');
  assert.equal(jksScan.artifacts.stores[0].format, 'JKS-v2');
  assert.equal(jksScan.artifacts.stores[0].certificateCount, 1);
  assert.ok(jksScan.findings.some((f) => f.ruleId === 'TRUST-001'));
  assert.ok(jksScan.findings.some((f) => f.ruleId === 'TRUST-002'));
  assert.ok(jksScan.artifacts.remediationCommands.some((c) => c.includes('keytool -delete')));

  // 5D. Encrypted PKCS#12 `cacerts` defaulting to ENCRYPTED_PKCS12_UNREAD (Fix #6 + Step 2 A2 guardrail!)
  const cacertsP12 = path.join(tmpDir, 'cacerts');
  fs.copyFileSync(p123des, cacertsP12);
  const defaultScan = scanTrustStores(cacertsP12);
  assert.equal(defaultScan.artifacts.stores[0].status, 'ENCRYPTED_PKCS12_UNREAD');
  assert.ok(defaultScan.findings.some((f) => f.ruleId === 'TRUST-003'));

  // Wrong password -> still ENCRYPTED_PKCS12_UNREAD (never silent 0 CAs)
  const badPassScan = scanTrustStores(cacertsP12, { password: 'wrong-password' });
  assert.equal(badPassScan.artifacts.stores[0].status, 'ENCRYPTED_PKCS12_UNREAD');
  assert.ok(badPassScan.findings.some((f) => f.ruleId === 'TRUST-003'));

  // Explicit opt-in allowDefaultCacertsPassword: true -> decrypts via pure-Node RFC 7292 & catches TRUST-001!
  const optInScan = scanTrustStores(cacertsP12, { allowDefaultCacertsPassword: true });
  assert.equal(optInScan.artifacts.stores[0].status, 'OK');
  assert.equal(optInScan.artifacts.stores[0].certificateCount, 1);
  assert.ok(optInScan.findings.some((f) => f.ruleId === 'TRUST-001'));

  // 5E. LEGACY-AIRBAG v3 (CMAN 26ai & Sidecar) + TOPO-GUARD FIPS 140-3 migration compiler
  const cmanPack = compileLegacyAirbag({
    legacyVersion: '11g',
    mode: 'cman',
    targetHost: '10.10.2.15',
    targetPort: 1521,
    pqcMode: 'hybrid',
  });
  const cmanOra = cmanPack.artifacts.files['cman.ora'];
  assert.match(cmanOra, /TLS_KEY_EXCHANGE_GROUPS\s*=\s*\(hybrid,ml-kem\)/);
  assert.match(cmanOra, /\(ip_rate_interval=60\)/);
  assert.doesNotMatch(cmanOra, /PASSWORD_CMAN/i);
  assert.equal((cmanOra.match(/WALLET_LOCATION\s*=/g) || []).length, 1);

  const sidecarPack = compileLegacyAirbag({
    legacyVersion: '12c',
    mode: 'sidecar',
    targetHost: '10.10.2.16',
    targetPort: 2484,
  });
  assert.match(sidecarPack.artifacts.files['sidecar/haproxy-openssl35-mlkem.cfg'], /SecP384r1MLKEM1024/);

  const rdsMig = compileFips1403WalletMigration(w3des, { topology: 'aws-rds-oracle', oracleVersion: '19c' });
  const rdsManifest = JSON.parse(rdsMig.files['manifest.json']);
  assert.equal(rdsManifest.topoGuardZeroSysdbaEnforced, true);
  assert.equal(rdsMig.files['01_convert_3des_wallet_to_aes256.sh'], undefined);
  assert.equal(rdsMig.files['02_wallet_root_and_rman_preflight.sql'], undefined);
  for (const content of Object.values(rdsMig.files)) {
    assert.doesNotMatch(content, /\bAS\s+SYSDBA\b|orapki\s+wallet\s+convert/i, 'Zero SYSDBA or orapki convert in aws-rds-oracle migration');
    assert.doesNotMatch(content, /V\$ENCRYPTION_WALLET/i, 'Zero V$ENCRYPTION_WALLET auto-open');
  }
  const onpremMig = compileFips1403WalletMigration(w3des, { topology: 'onprem-linux', oracleVersion: '19c' });
  assert.match(onpremMig.files['01_convert_3des_wallet_to_aes256.sh'], /orapki wallet convert -wallet/);
  assert.doesNotMatch(onpremMig.files['02_wallet_root_and_rman_preflight.sql'], /SELECT[\s\S]*V\$ENCRYPTION_WALLET/i);
});

// =============================================================================
// SUITE 6: pqcReceipt Sign/Verify, 4-Plane Mosca HNDL & Merkle Selective-Disclosure
// =============================================================================
test('Suite 6: Dual-PQC/Ed25519 Receipts, 4-Plane Mosca HNDL & OPSEC Selective-Disclosure Merkle Tamper Rejection', () => {
  const secretReport = {
    target: { version: '19c', topology: 'onprem-linux' },
    summary: {
      hardeningScore: 78,
      pqcReadinessScore: 62,
      cvesFlagged: ['CVE-2026-127507', 'CVE-2026-114820'],
    },
    findings: [
      {
        ruleId: 'XDB-001',
        severity: 'CRITICAL',
        file: '/u01/secret/10.77.88.99/FINPROD_CDB/listener.ora',
        evidence: 'Exposed host 10.77.88.99 SID=FINPROD_CDB',
      },
      {
        ruleId: 'WIRE-002',
        severity: 'CRITICAL',
        file: '10.77.88.99:2484',
        evidence: 'Missing ML-KEM on 10.77.88.99',
      },
      {
        ruleId: 'WALLET-001',
        severity: 'CRITICAL',
        file: '/u01/wallet/ewallet.p12',
        evidence: '3DES PBE wallet',
      },
    ],
    passedRules: ['TRUST-001', 'CMAN-001', 'ORCL-PQC-006'],
  };

  // 4-plane Mosca calculus check
  const mosca = computeMoscaHndlScore(secretReport, {
    shelfLifeYears: 10,
    crqcHorizonYear: 2033,
    currentYear: 2026,
  });
  assert.equal(mosca.crqcHorizonYears, 7);
  assert.ok(mosca.planes.wire.deltaYears > 0, 'Wire plane must have positive HNDL deficit');
  assert.ok(mosca.planes.tdeLive.groverEffectivePqBits < 128, '3DES wallet flags weak effective PQ bits');
  assert.ok(['CRITICAL', 'HIGH'].includes(mosca.overallRisk));

  // Sign & offline verify receipt
  const sealed = signReceipt(secretReport, { deterministicSaltSeed: 'suite6-seed' });
  assert.equal(sealed.envelope.schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/sign-receipt');
  const vfyOk = verifyReceipt(sealed.receipt, secretReport, sealed.publicKeyBundle);
  assert.equal(vfyOk.valid, true);
  assert.equal(vfyOk.checks.digestMatch, true);
  assert.equal(vfyOk.checks.primarySigValid, true);

  // Tamper artifact -> verifyReceipt MUST fail
  const tamperedArtifact = structuredClone(secretReport);
  tamperedArtifact.summary.hardeningScore = 100;
  assert.equal(verifyReceipt(sealed.receipt, tamperedArtifact, sealed.publicKeyBundle).valid, false);

  // OPSEC-safe selective disclosure (redacting all private evidence!)
  const disclosure = createSelectiveDisclosure(sealed.receipt, sealed.merkleTree, {
    rules: ['TRUST-001', 'CMAN-001', 'XDB-001'],
    redactEvidence: true,
  });
  const serialized = JSON.stringify(disclosure);
  assert.doesNotMatch(serialized, /10\.77\.88\.99/, 'Zero internal IP leak allowed');
  assert.doesNotMatch(serialized, /FINPROD_CDB/, 'Zero internal SID leak allowed');
  assert.doesNotMatch(serialized, /\/u01\/secret\//, 'Zero internal path leak allowed');

  const t0 = performance.now();
  const discOk = verifySelectiveDisclosure(disclosure, sealed.publicKeyBundle);
  const elapsedMs = performance.now() - t0;
  assert.equal(discOk.valid, true);
  assert.equal(discOk.verifiedRules.length, 3);
  assert.ok(elapsedMs < 100, `Expected fast offline disclosure verify, took ${elapsedMs}ms`);

  // 4 independent 1-bit tamper tests on disclosure proof:
  // (a) verdict tamper
  const tVerdict = structuredClone(disclosure);
  tVerdict.disclosedLeaves[2].verdict = 'PASS';
  assert.equal(verifySelectiveDisclosure(tVerdict, sealed.publicKeyBundle).valid, false);

  // (b) Merkle sibling hash 1-hex-char flip
  const tSibling = structuredClone(disclosure);
  const origHash = tSibling.disclosedLeaves[0].proof[0].hash;
  tSibling.disclosedLeaves[0].proof[0].hash = (origHash[0] === 'a' ? 'b' : 'a') + origHash.slice(1);
  assert.equal(verifySelectiveDisclosure(tSibling, sealed.publicKeyBundle).valid, false);

  // (c) aggregate score tamper
  const tScore = structuredClone(disclosure);
  tScore.header.aggregatePosture.hardeningScore = 99;
  assert.equal(verifySelectiveDisclosure(tScore, sealed.publicKeyBundle).valid, false);

  // (d) signature hex 1-char flip
  const tSig = structuredClone(disclosure);
  const sHex = tSig.signatures.primary.signatureHex;
  tSig.signatures.primary.signatureHex = (sHex[0] === '0' ? '1' : '0') + sHex.slice(1);
  assert.equal(verifySelectiveDisclosure(tSig, sealed.publicKeyBundle).valid, false);
});

// =============================================================================
// SUITE 7: Polyglot Oracle Driver PQC Cutover Matrix (driverInterop.mjs)
// =============================================================================
test('Suite 7: Polyglot Oracle Driver PQC Cutover Matrix (ojdbc11, Node 20, godror, ODP.NET, Python 3.11)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'syz-loop-s7-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  fs.writeFileSync(
    path.join(tmpDir, 'pom.xml'),
    '<project><properties><java.version>21</java.version></properties><dependencies><dependency><artifactId>ojdbc11</artifactId><version>23.4.0.24.05</version></dependency></dependencies></project>'
  );
  fs.writeFileSync(
    path.join(tmpDir, 'package.json'),
    JSON.stringify({ name: 'billing-api', engines: { node: '>=20.11.0' }, dependencies: { oracledb: '^6.5.0' } })
  );
  fs.writeFileSync(
    path.join(tmpDir, 'go.mod'),
    'module corp.example/ledger\n\ngo 1.24\n\nrequire github.com/godror/godror v0.44.0\n'
  );
  fs.writeFileSync(
    path.join(tmpDir, 'Treasury.csproj'),
    '<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Oracle.ManagedDataAccess" Version="23.4.0" /></ItemGroup></Project>'
  );
  fs.writeFileSync(
    path.join(tmpDir, 'pyproject.toml'),
    '[project]\nrequires-python = ">=3.11"\ndependencies = ["oracledb>=2.4.0"]\n'
  );

  const diskInv = scanRepoOracleDrivers(tmpDir);
  assert.equal(diskInv.driverCount, 5);

  const syncReport = evaluatePqcInteropMatrixSync(diskInv, {
    pqcMode: 'hybrid',
    certMode: 'ml-dsa-87',
    targetOs: 'mixed',
  });
  assert.equal(typeof syncReport.then, 'undefined', 'Sync evaluator must not return a Promise');
  assert.equal(syncReport.schema, 'https://syzygy-pqc.dev/schemas/oracle-shield-v3/pqc-interop');
  assert.equal(syncReport.summary.driversAnalyzed, 5);
  assert.equal(syncReport.summary.breakCount, 5);
  assert.equal(syncReport.summary.cutoverSafe, false);

  const asyncReport = await evaluatePqcInteropMatrix(diskInv, {
    pqcMode: 'hybrid',
    certMode: 'ml-dsa-87',
    targetOs: 'mixed',
  });
  assert.deepEqual(asyncReport.summary, syncReport.summary);

  // Modernized clean driver map (Go 1.26 + Node 24.7 + Python 3.13.16 under classical ECDSA cert + hybrid ML-KEM) -> cutoverSafe=true!
  const modernInv = scanDriverFileMap({
    'go.mod': 'module ok\ngo 1.26\nrequire github.com/godror/godror v0.48.0\n',
    'package.json': JSON.stringify({ engines: { node: '>=24.7.0' }, dependencies: { oracledb: '^6.8.0' } }),
    'pyproject.toml': '[project]\nrequires-python = ">=3.13.16"\ndependencies = ["oracledb>=3.1.0"]\n',
  });
  const modernReport = evaluatePqcInteropMatrixSync(modernInv, {
    pqcMode: 'hybrid',
    certMode: 'classical',
    targetOs: 'linux',
  });
  assert.equal(modernReport.summary.breakCount, 0);
  assert.equal(modernReport.summary.cutoverSafe, true);
});
