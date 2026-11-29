// Runs the official MCP conformance suite through the gateway.
//
// The suite cannot send request headers of its own, and the gateway refuses
// any request without a caller, so this script creates a throwaway key for the
// test caller and serves a small proxy on localhost that adds it to every
// request. The proxy keeps Host and Origin as the suite sent them, so the
// gateway sees what a client would send.
//
// Usage: node run.mjs                 run every revision's requirement set
//        node run.mjs 2025-11-25      run one revision's requirement set
//        node run.mjs break           check that a broken reply fails the suite
//        node run.mjs scenario NAME... run named scenarios at 2026-07-28
import { spawn } from 'node:child_process';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import http from 'node:http';

const REVISIONS = ['2025-11-25', '2026-07-28'];
const PROXY_PORT = 3100;
const SUITE_URL = `http://localhost:${PROXY_PORT}/mcp`;
const gatewayURL = new URL(process.env.GATEWAY_URL ?? 'http://gateway:8080/conformance/');
const controlURL = process.env.CONTROL_URL ?? 'http://gateway:9696';
const secret = process.env.TYK_GW_SECRET;
if (!secret) throw new Error('TYK_GW_SECRET is required to create the test key');

// Creates a key for the test caller on the conformance proxy. Tyk generates the
// key; it exists only in this stack's Redis.
async function createKey() {
  const caller = JSON.parse(readFileSync(new URL('./caller.json', import.meta.url)));
  const res = await fetch(`${controlURL}/tyk/keys/create`, {
    method: 'POST',
    headers: { 'X-Tyk-Authorization': secret, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      access_rights: { conformance: { api_id: 'conformance', api_name: 'Conformance', versions: ['Default'] } },
      quota_max: -1, rate: 1000, per: 1,
      meta_data: { cedar: caller },
    }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || typeof body.key !== 'string') {
    throw new Error(`creating the test key failed: HTTP ${res.status} ${JSON.stringify(body.message ?? '')}`);
  }
  return body.key;
}

// Changes the JSON-RPC version of every JSON reply to one MCP does not allow.
// The suite checks every message against the specification's schema, so it
// must report this. Used only by the break check.
function breakVersion(message) {
  if (Array.isArray(message)) return message.map(breakVersion);
  if (message && typeof message === 'object' && 'jsonrpc' in message) return { ...message, jsonrpc: '1.0' };
  return message;
}

function serveProxy(key, broken) {
  const server = http.createServer((req, res) => {
    const target = new URL(gatewayURL);
    target.search = new URL(req.url, 'http://localhost').search;
    const upstream = http.request(target, {
      method: req.method,
      headers: { ...req.headers, 'x-api-key': key },
      setHost: false,
    }, (reply) => {
      const json = (reply.headers['content-type'] ?? '').startsWith('application/json');
      if (!broken || !json) {
        res.writeHead(reply.statusCode, reply.headers);
        reply.pipe(res);
        return;
      }
      const chunks = [];
      reply.on('data', (c) => chunks.push(c));
      reply.on('end', () => {
        let body = Buffer.concat(chunks);
        try { body = Buffer.from(JSON.stringify(breakVersion(JSON.parse(body)))); } catch { /* not JSON after all: pass it on */ }
        const headers = { ...reply.headers, 'content-length': String(body.length) };
        delete headers['transfer-encoding'];
        res.writeHead(reply.statusCode, headers);
        res.end(body);
      });
    });
    upstream.on('error', (err) => {
      console.error(`proxy: ${req.method} ${req.url}: ${err.message}`);
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.on('aborted', () => upstream.destroy());
    res.on('close', () => upstream.destroy());
    req.pipe(upstream);
  });
  return new Promise((resolve) => server.listen(PROXY_PORT, '127.0.0.1', () => resolve(server)));
}

// Runs the suite as a child process; the proxy keeps serving it meanwhile.
function suite(args) {
  return new Promise((resolve, reject) => {
    const run = spawn('node_modules/.bin/conformance', ['server', '--url', SUITE_URL, ...args], { stdio: 'inherit' });
    run.on('error', reject);
    run.on('exit', (code, signal) => resolve(signal ? 1 : code));
  });
}

// Whether any checks.json under dir records a failed check.
function hasFailedCheck(dir) {
  if (!existsSync(dir)) return false;
  return readdirSync(dir, { recursive: true }).some((f) => f.endsWith('checks.json')
    && JSON.parse(readFileSync(join(dir, f))).some((c) => c.status === 'FAILURE'));
}

// Runs one revision's requirement set against its own expected failures.
async function requirements(revision) {
  const args = ['--requirements', revision, '-o', `results/${revision}`];
  const baseline = `expected-failures/${revision}.yaml`;
  if (existsSync(baseline)) args.push('--expected-failures', baseline);
  console.log(`\n=== Requirements for ${revision} ===`);
  return await suite(args);
}

// The suite must fail when replies no longer match their requests. Exit 1 alone
// is not enough, since the suite also exits 1 when it cannot run at all, so the
// results must hold a failed check.
async function breakCheck() {
  console.log('\n=== Break check: replies with a wrong JSON-RPC version must fail the suite ===');
  const status = await suite(['--scenario', 'tools-list', '--spec-version', '2026-07-28', '-o', 'results/break']);
  const failed = hasFailedCheck('results/break');
  if (status === 1 && failed) {
    console.log('Break check passed: the suite reported failed checks.');
    return 0;
  }
  console.error(`Break check failed: suite exited ${status}, failed checks in results: ${failed}.`);
  return 1;
}

const [mode, ...rest] = process.argv.slice(2);
const key = await createKey();
const broken = mode === 'break';
const server = await serveProxy(key, broken);
let status = 0;
try {
  if (broken) {
    status = await breakCheck();
  } else if (mode === 'scenario') {
    for (const name of rest) {
      console.log(`\n=== Scenario ${name} at 2026-07-28 ===`);
      if (await suite(['--scenario', name, '--spec-version', '2026-07-28', '-o', `results/${name}`]) !== 0) status = 1;
    }
  } else {
    for (const revision of mode ? [mode] : REVISIONS) {
      if (await requirements(revision) !== 0) status = 1;
    }
  }
} finally {
  server.close();
}
process.exit(status);
