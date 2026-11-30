// Runs the official MCP conformance suite through the gateway.
//
// The suite cannot send request headers of its own, and the gateway refuses
// any request without a caller, so this script creates a throwaway key for the
// test caller and serves a small proxy on localhost that adds it to every
// request. The proxy keeps Host and Origin as the suite sent them, so the
// gateway sees what a client would send.
//
// The proxy routes by the first path segment, so the suite reaches the
// gateway proxy named there: /conformance/mcp reaches /conformance/.
//
// Usage: node run.mjs              run every revision's requirement set
//        node run.mjs 2025-11-25   run one revision's requirement set
//        node run.mjs headers      run the 2026-07-28 header scenarios against
//                                  the SDK test servers
//        node run.mjs break        check that a broken reply fails the suite
import { spawn } from 'node:child_process';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import http from 'node:http';

const REVISIONS = ['2025-11-25', '2026-07-28'];
const PROXY_PORT = 3100;
// The gateway proxies the test caller may use, by Tyk API ID.
const PROXIES = ['conformance', 'conformance-ts', 'conformance-py'];
// The SDK test servers declare the x-mcp-header properties the header
// scenarios need; the reference server declares none.
const HEADER_PROXIES = ['conformance-ts', 'conformance-py'];
const HEADER_SCENARIOS = ['http-header-validation', 'http-custom-header-server-validation'];
const gatewayURL = new URL(process.env.GATEWAY_URL ?? 'http://gateway:8080/');
const controlURL = process.env.CONTROL_URL ?? 'http://gateway:9696';
const secret = process.env.TYK_GW_SECRET;
if (!secret) throw new Error('TYK_GW_SECRET is required to create the test key');

// Creates a key for the test caller on this stack's proxies. Tyk generates
// the key; it exists only in this stack's Redis.
async function createKey() {
  const caller = JSON.parse(readFileSync(new URL('./caller.json', import.meta.url)));
  const res = await fetch(`${controlURL}/tyk/keys/create`, {
    method: 'POST',
    headers: { 'X-Tyk-Authorization': secret, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      access_rights: Object.fromEntries(PROXIES.map((id) => [id, { api_id: id, api_name: id, versions: ['Default'] }])),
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
    const incoming = new URL(req.url, 'http://localhost');
    const proxy = incoming.pathname.split('/')[1];
    if (!PROXIES.includes(proxy)) {
      res.writeHead(404).end();
      return;
    }
    const target = new URL(`${proxy}/`, gatewayURL);
    target.search = incoming.search;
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

// Runs the suite against one gateway proxy as a child process; the proxy
// keeps serving it meanwhile.
function suite(proxy, args) {
  const url = `http://localhost:${PROXY_PORT}/${proxy}/mcp`;
  return new Promise((resolve, reject) => {
    const run = spawn('node_modules/.bin/conformance', ['server', '--url', url, ...args], { stdio: 'inherit' });
    run.on('error', reject);
    run.on('exit', (code, signal) => resolve(signal ? 1 : code));
  });
}

// Whether the results under dir show the suite's schema check rejecting a
// message whose JSON-RPC version is the one the break proxy wrote.
function brokenVersionRejected(dir) {
  if (!existsSync(dir)) return false;
  return readdirSync(dir, { recursive: true }).some((f) => f.endsWith('checks.json')
    && JSON.parse(readFileSync(join(dir, f))).some((c) => c.id === 'wire-schema-valid'
      && c.status === 'FAILURE'
      && (c.details?.violations ?? []).some((v) => v.message?.jsonrpc === '1.0')));
}

// Runs one revision's requirement set against its own expected failures.
async function requirements(revision) {
  const args = ['--requirements', revision, '-o', `results/${revision}`];
  const baseline = `expected-failures/${revision}.yaml`;
  if (existsSync(baseline)) args.push('--expected-failures', baseline);
  console.log(`\n=== Requirements for ${revision} ===`);
  return await suite('conformance', args);
}

// Runs the 2026-07-28 header scenarios, which the suite keeps pending, by
// name against each SDK test server. An expected-failures file, even an empty
// one, makes the suite count warnings as failures, so a rejection without the
// -32020 error code, which it grades only as a warning for standard headers,
// fails the run.
async function headers() {
  let status = 0;
  for (const proxy of HEADER_PROXIES) {
    for (const scenario of HEADER_SCENARIOS) {
      console.log(`\n=== ${scenario} through ${proxy} ===`);
      const args = ['--scenario', scenario, '--spec-version', '2026-07-28',
        '--expected-failures', 'expected-failures/headers.yaml', '-o', `results/headers/${proxy}`];
      if (await suite(proxy, args) !== 0) status = 1;
    }
  }
  return status;
}

// The suite must fail when replies break the protocol. Exit 1 alone is not
// enough, since the suite also exits 1 when it cannot run at all or fails for
// another reason, so the results must show its schema check rejecting one of
// the changed replies. Replies on 2026-07-28 are plain JSON, which the proxy
// rewrites; event streams pass through unchanged.
async function breakCheck() {
  console.log('\n=== Break check: replies with a wrong JSON-RPC version must fail the suite ===');
  const status = await suite('conformance', ['--scenario', 'tools-list', '--spec-version', '2026-07-28', '-o', 'results/break']);
  const failed = brokenVersionRejected('results/break');
  if (status === 1 && failed) {
    console.log('Break check passed: the suite rejected the wrong JSON-RPC version (wire-schema-valid).');
    return 0;
  }
  console.error(`Break check failed: suite exited ${status}, changed version rejected: ${failed}.`);
  return 1;
}

const [mode] = process.argv.slice(2);
const key = await createKey();
const broken = mode === 'break';
const server = await serveProxy(key, broken);
let status = 0;
try {
  if (broken) {
    status = await breakCheck();
  } else if (mode === 'headers') {
    status = await headers();
  } else {
    for (const revision of mode ? [mode] : REVISIONS) {
      if (await requirements(revision) !== 0) status = 1;
    }
  }
} finally {
  server.close();
}
process.exit(status);
