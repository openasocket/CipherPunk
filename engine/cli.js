#!/usr/bin/env node
'use strict';
// Unified CipherPunk CLI Router (engine/cli.js).
// Zero npm runtime dependencies (Node >= 18). Enforces <= 8 KiB compact JSON stdout.

const fs = require('fs');
const path = require('path');
const { scanRepository, probeRuntimeReadiness, fitCompactSummaryBudget } = require('./cbom-scan');
const { simulateWireBudget } = require('./wire-budget');
const { generateMigrationPlan } = require('./migration-planner');
const { probeTlsEndpoint } = require('./tls-cert-probe');
const { runKatHarness } = require('./kat-harness');
const { inspectDatasets, loadCatalog, isEnclaveMode } = require('./datasets');

const MAX_STDOUT_JSON_BYTES = 8192;

function formatHelp() {
  return [
    'CipherPunk CLI (Quantum Quint / Quantum Quinn) — Applied Crypto & PQC Readiness',
    '',
    'Usage: node engine/cli.js <command> [target] [options]',
    '',
    'Commands:',
    '  audit [dir]       Scan classical bugs (CP-CLS-*) & PQC readiness (CP-PQC-*), emit CBOM/SARIF/CRYPTO.md',
    '  wire-budget [dir] Simulate PQC wire-size impact on cookies, headers, JWTs, DB columns, and MTU',
    '  plan [dir]        Generate 4-wave zero-downtime migration plan (add --emit-flashmob for plan.json)',
    '  probe             Attested TLS PQC group & certificate probe (--host, --port, --attestation)',
    '  kat               Run air-gapped NIST PQC catalog integrity & KAT/property verification harness',
    '  datasets          Inspect & verify pinned pqc-nist-catalog SHA-256 digest',
    '  doctor            Inspect local runtime PQC readiness and catalog health',
    '',
    'Options:',
    '  --json                  Emit compact <= 8 KiB machine-readable JSON to stdout',
    '  --enclave               Air-gapped mode (hard-blocks outbound network probes)',
    '  --out <dir>             Directory for full artifacts (cbom.cdx.json, findings.sarif, CRYPTO.md, plan.json)',
    '  --emit-flashmob         (plan) Emit CrewFlashMob-compatible plan.json payload',
    '  --host <host>           (probe / plan --emit-flashmob) Target host or CrewFlashMob harness',
    '  --port <port>           (probe) Target TLS port (default: 443)',
    '  --attestation <file>    (probe) Signed scope attestation file for non-loopback hosts',
    '  --catalog <file>        (kat / datasets) Verify custom catalog file fail-closed',
    '  -h, --help              Show help',
  ].join('\n');
}

function parseArgs(argv) {
  const args = argv.slice();
  const out = {
    command: null,
    target: '.',
    json: false,
    enclave: false,
    outDir: null,
    emitFlashmob: false,
    host: null,
    port: null,
    attestation: null,
    catalogPath: null,
    algorithms: null,
    help: false,
  };

  for (let i = 0; i < args.length; i += 1) {
    const tok = String(args[i]);
    if (tok === '--help' || tok === '-h') {
      out.help = true;
    } else if (tok === '--json') {
      out.json = true;
    } else if (tok === '--enclave') {
      out.enclave = true;
    } else if (tok === '--emit-flashmob') {
      out.emitFlashmob = true;
    } else if (tok === '--out' || tok.startsWith('--out=')) {
      out.outDir = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
    } else if (tok === '--host' || tok.startsWith('--host=')) {
      out.host = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
    } else if (tok === '--port' || tok.startsWith('--port=')) {
      out.port = Number(tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i]);
    } else if (tok === '--attestation' || tok.startsWith('--attestation=')) {
      out.attestation = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
    } else if (tok === '--catalog' || tok.startsWith('--catalog=')) {
      out.catalogPath = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
    } else if (tok === '--algorithms' || tok.startsWith('--algorithms=')) {
      const val = tok.includes('=') ? tok.slice(tok.indexOf('=') + 1) : args[++i];
      out.algorithms = String(val || '').split(',').map((s) => s.trim()).filter(Boolean);
    } else if (!tok.startsWith('-')) {
      if (!out.command) out.command = tok;
      else out.target = tok;
    } else {
      throw new Error(`Unknown CLI option: ${tok}`);
    }
  }

  return out;
}

function enforceCompactStdout(payload) {
  let obj = payload;
  let str = JSON.stringify(obj);
  if (Buffer.byteLength(str, 'utf8') <= MAX_STDOUT_JSON_BYTES) return str;
  if (obj && typeof obj === 'object' && Array.isArray(obj.topFindings)) {
    obj = fitCompactSummaryBudget(obj, MAX_STDOUT_JSON_BYTES);
    str = JSON.stringify(obj);
  }
  if (Buffer.byteLength(str, 'utf8') > MAX_STDOUT_JSON_BYTES && obj && typeof obj === 'object') {
    const slim = {
      persona: obj.persona || 'cipherpunk',
      wireEnvelope: obj.wireEnvelope || '[CIPHERPUNK-CRYPTO]',
      mode: obj.mode || 'unknown',
      summary: obj.summary || obj.counts || {},
      artifacts: obj.artifacts || {},
      truncated: true,
    };
    str = JSON.stringify(slim);
  }
  return str;
}

function runDoctor(options = {}) {
  const catalogLoaded = loadCatalog(options);
  const runtimes = probeRuntimeReadiness(options.target || '.', catalogLoaded.data);
  return {
    persona: 'cipherpunk',
    wireEnvelope: '[CIPHERPUNK-CRYPTO]',
    mode: 'doctor',
    enclave: isEnclaveMode(options, options.env || process.env),
    node: process.versions.node,
    openssl: process.versions.openssl,
    catalog: {
      id: catalogLoaded.data.id,
      version: catalogLoaded.data.catalogVersion,
      sha256: catalogLoaded.integrity.actualSha256,
      verified: catalogLoaded.integrity.ok,
    },
    runtimes,
    ok: catalogLoaded.integrity.ok,
  };
}

async function runCli(argv = process.argv.slice(2), env = process.env) {
  const opts = parseArgs(argv);
  if (opts.help || !opts.command) {
    return { exitCode: 0, text: formatHelp() };
  }

  const enclave = isEnclaveMode({ enclave: opts.enclave }, env);
  let payload;

  if (opts.command === 'audit') {
    const res = scanRepository(opts.target, { outDir: opts.outDir, enclave });
    payload = res.summary;
  } else if (opts.command === 'wire-budget') {
    payload = simulateWireBudget(opts.target, { algorithms: opts.algorithms, enclave });
  } else if (opts.command === 'plan') {
    payload = generateMigrationPlan(opts.target, {
      outDir: opts.outDir,
      enclave,
      emitFlashmob: opts.emitFlashmob,
      host: opts.host || 'antigravity',
    });
  } else if (opts.command === 'probe') {
    payload = await probeTlsEndpoint({
      host: opts.host || '127.0.0.1',
      port: opts.port || 443,
      attestation: opts.attestation,
      enclave,
      env,
    });
  } else if (opts.command === 'kat') {
    payload = runKatHarness({ catalogPath: opts.catalogPath, enclave, env });
  } else if (opts.command === 'datasets') {
    payload = {
      persona: 'cipherpunk',
      wireEnvelope: '[CIPHERPUNK-CRYPTO]',
      mode: 'datasets',
      ...inspectDatasets({ catalogPath: opts.catalogPath, enclave, env }),
    };
  } else if (opts.command === 'doctor') {
    payload = runDoctor({ target: opts.target, catalogPath: opts.catalogPath, enclave, env });
  } else {
    throw new Error(`Unknown command: ${opts.command}`);
  }

  if (opts.json) {
    return { exitCode: 0, text: enforceCompactStdout(payload), payload };
  }

  const pretty = [
    `[CIPHERPUNK-CRYPTO] command=${opts.command} enclave=${enclave}`,
    enforceCompactStdout(payload),
  ].join('\n');
  return { exitCode: 0, text: pretty, payload };
}

if (require.main === module) {
  runCli(process.argv.slice(2), process.env)
    .then((res) => {
      process.stdout.write(res.text + '\n');
      process.exit(res.exitCode);
    })
    .catch((err) => {
      process.stderr.write(`Error [${err.code || 'CLI_ERROR'}]: ${err.message}\n`);
      process.exit(1);
    });
}

module.exports = {
  MAX_STDOUT_JSON_BYTES,
  formatHelp,
  parseArgs,
  enforceCompactStdout,
  runDoctor,
  runCli,
};
