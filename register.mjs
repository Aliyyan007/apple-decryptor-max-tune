#!/usr/bin/env node
// MaxTune Apple decryptor sidecar: authenticated reverse proxy + fleet
// registration/heartbeat. The upstream wrapper API itself is unauthenticated,
// so this process is the security boundary workers are allowed to reach.
//
// Required:
//   MAXTUNE_MAIN_URL=https://your-main-app.example
//   FLEET_SHARED_KEY=64 hex characters (or APPLE_DECRYPTOR_SHARED_KEY)
// Optional:
//   WRAPPER_PUBLIC_URL=auto:gcp | https://host:port
//   WRAPPER_LOCAL_URL=http://127.0.0.1:12341
//   WRAPPER_PUBLIC_PORT=12340
//   TLS_CERT_FILE/TLS_KEY_FILE — when present, the public listener is HTTPS
//   WRAPPER_TLS_FINGERPRINT_FILE — registered for worker certificate pinning
//   WRAPPER_MAX_CONCURRENCY=1 (conservative default for e2-micro)
import http from 'http';
import https from 'https';
import fs from 'fs';
import crypto from 'crypto';
import os from 'os';

const clean = (v) => String(v ?? '').trim();
const MAIN_URL = clean(process.env.MAXTUNE_MAIN_URL ?? process.env.FLEET_MAIN_URL).replace(/\/+$/, '');
const SECRET = clean(process.env.APPLE_DECRYPTOR_SHARED_KEY ?? process.env.FLEET_SHARED_KEY);
const INTERVAL = Math.max(15, Number(process.env.HEARTBEAT_SECONDS ?? 45)) * 1000;
const RAW_PUBLIC = clean(process.env.WRAPPER_PUBLIC_URL ?? 'auto:gcp');
const LOCAL_URL = clean(process.env.WRAPPER_LOCAL_URL ?? 'http://127.0.0.1:12341').replace(/\/+$/, '');
const PUBLIC_PORT = Math.max(1, Number(process.env.WRAPPER_PUBLIC_PORT ?? 12340) || 12340);
const BIND_HOST = clean(process.env.WRAPPER_BIND_HOST ?? '0.0.0.0');
const MAX_CONCURRENCY = Math.max(1, Math.min(8, Number(process.env.WRAPPER_MAX_CONCURRENCY ?? 1) || 1));
const CERT_FILE = clean(process.env.TLS_CERT_FILE ?? '/opt/maxtune-decryptor/tls/cert.pem');
const KEY_FILE = clean(process.env.TLS_KEY_FILE ?? '/opt/maxtune-decryptor/tls/key.pem');
const FP_FILE = clean(process.env.WRAPPER_TLS_FINGERPRINT_FILE ?? '/opt/maxtune-decryptor/tls/fingerprint256.txt');

if (!MAIN_URL) {
    console.error('[decryptor] MAXTUNE_MAIN_URL is required');
    process.exit(1);
}
if (!SECRET || SECRET.length < 32) {
    console.error('[decryptor] FLEET_SHARED_KEY/APPLE_DECRYPTOR_SHARED_KEY must be a 32-byte random secret (64 hex characters recommended)');
    process.exit(1);
}
if (!/^https:\/\//i.test(MAIN_URL) && !/^http:\/\/(127\.|localhost|\[::1\])/i.test(MAIN_URL)) {
    console.error('[decryptor] MAXTUNE_MAIN_URL must use HTTPS outside localhost');
    process.exit(1);
}

const hasTls = fs.existsSync(CERT_FILE) && fs.existsSync(KEY_FILE);
let tlsFingerprint = '';
if (hasTls) {
    try {
        tlsFingerprint = clean(fs.readFileSync(FP_FILE, 'utf8')).replace(/[^A-Fa-f0-9:]/g, '');
        if (!tlsFingerprint) tlsFingerprint = new crypto.X509Certificate(fs.readFileSync(CERT_FILE)).fingerprint256;
    } catch (e) {
        console.warn(`[decryptor] TLS fingerprint unavailable: ${e?.message ?? e}`);
    }
}
const transport = hasTls ? (tlsFingerprint ? 'https-pinned' : 'https') : 'http-auth';

function timingSafeSecret(got) {
    const a = crypto.createHash('sha256').update(String(got ?? '')).digest();
    const b = crypto.createHash('sha256').update(SECRET).digest();
    return crypto.timingSafeEqual(a, b);
}

async function resolvePublicUrl() {
    const scheme = hasTls ? 'https' : 'http';
    if (/^https?:\/\//.test(RAW_PUBLIC)) return RAW_PUBLIC.replace(/\/+$/, '');
    if (/^auto(:gcp)?$/i.test(RAW_PUBLIC)) {
        try {
            const res = await fetch('http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip', {
                headers: { 'Metadata-Flavor': 'Google' },
                signal: AbortSignal.timeout(5000)
            });
            const ip = (await res.text()).trim();
            if (/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return `${scheme}://${ip}:${PUBLIC_PORT}`;
        } catch {}
        throw new Error('auto:gcp requested but no GCP external IP was returned');
    }
    throw new Error('WRAPPER_PUBLIC_URL must be an http(s) URL or auto:gcp');
}

let PUBLIC_URL = await resolvePublicUrl().catch((e) => {
    console.error(`[decryptor] ${e.message}`);
    process.exit(1);
});

function copyRequestHeaders(req) {
    const out = {};
    for (const [name, value] of Object.entries(req.headers)) {
        const lower = name.toLowerCase();
        if (['host', 'connection', 'proxy-connection', 'keep-alive', 'transfer-encoding', 'authorization'].includes(lower)) continue;
        if (value !== undefined) out[lower] = value;
    }
    return out;
}

function proxyHandler(req, res) {
    const url = new URL(req.url ?? '/', 'http://local');
    if (url.pathname === '/healthz') {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end('{"ok":true}');
        return;
    }
    const auth = /^Bearer\s+(.+)$/i.exec(String(req.headers.authorization ?? ''))?.[1];
    if (!timingSafeSecret(auth)) {
        res.writeHead(401, { 'Content-Type': 'application/json', 'WWW-Authenticate': 'Bearer', 'Cache-Control': 'no-store' });
        res.end('{"code":401,"message":"unauthorized"}');
        return;
    }
    const target = new URL(LOCAL_URL);
    const upstream = http.request({
        hostname: target.hostname,
        port: target.port || 80,
        method: req.method,
        path: `${target.pathname === '/' ? '' : target.pathname}${url.pathname}${url.search}`,
        headers: copyRequestHeaders(req),
        timeout: 5 * 60 * 1000
    }, (upres) => {
        const headers = { ...upres.headers };
        delete headers.connection;
        delete headers['keep-alive'];
        res.writeHead(upres.statusCode ?? 502, headers);
        upres.pipe(res);
    });
    upstream.on('timeout', () => upstream.destroy(new Error('wrapper upstream timeout')));
    upstream.on('error', () => {
        if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'application/json' });
        if (!res.writableEnded) res.end('{"code":502,"message":"wrapper upstream unavailable"}');
    });
    req.on('aborted', () => upstream.destroy());
    req.pipe(upstream);
}

const server = hasTls
    ? https.createServer({ cert: fs.readFileSync(CERT_FILE), key: fs.readFileSync(KEY_FILE) }, proxyHandler)
    : http.createServer(proxyHandler);
server.listen(PUBLIC_PORT, BIND_HOST, () => {
    console.log(`[decryptor] authenticated ${hasTls ? 'HTTPS' : 'HTTP'} proxy listening on ${BIND_HOST}:${PUBLIC_PORT}`);
});
server.on('error', (e) => {
    console.error(`[decryptor] proxy failed to listen: ${e?.message ?? e}`);
    process.exit(1);
});

async function fleetPost(action, payload = {}) {
    const endpoint = `${MAIN_URL}/api/fleet`;
    const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${SECRET}` },
        body: JSON.stringify({ action, ...payload }),
        signal: AbortSignal.timeout(15000)
    });
    const j = await res.json().catch(() => null);
    if (!res.ok || !j?.success) throw new Error(j?.error ?? `fleet api http ${res.status}`);
    return j.data;
}

async function probeLocal() {
    const res = await fetch(`${LOCAL_URL}/status`, { signal: AbortSignal.timeout(20000) });
    const j = await res.json().catch(() => null);
    if (!res.ok || !j) return null;
    return {
        regions: (j?.data?.regions ?? []).map((x) => String(x).toLowerCase()),
        version: j?.data?.version ?? undefined
    };
}

async function heartbeat() {
    try {
        if (/^auto(:gcp)?$/i.test(RAW_PUBLIC)) {
            const fresh = await resolvePublicUrl().catch(() => null);
            if (fresh && fresh !== PUBLIC_URL) {
                console.log(`[decryptor] external IP changed ${PUBLIC_URL} -> ${fresh} — re-registering`);
                await fleetPost('deregister-apple-wrapper', { wrapper: { url: PUBLIC_URL } }).catch(() => {});
                PUBLIC_URL = fresh;
            }
        }
        const status = await probeLocal();
        if (!status?.regions?.length) {
            console.warn('[decryptor] wrapper not healthy or reports no regions — heartbeat skipped');
            return;
        }
        await fleetPost('register-apple-wrapper', {
            wrapper: {
                url: PUBLIC_URL,
                regions: status.regions,
                version: status.version,
                host: os.hostname(),
                authRequired: true,
                transport,
                tlsFingerprint,
                maxConcurrency: MAX_CONCURRENCY
            }
        });
        console.log(`[decryptor] registered ${PUBLIC_URL} regions=[${status.regions.join(',')}] transport=${transport}`);
    } catch (e) {
        console.warn(`[decryptor] heartbeat failed: ${e?.message ?? e}`);
    }
}

heartbeat();
setInterval(heartbeat, INTERVAL).unref?.();

async function shutdown() {
    try {
        await fleetPost('deregister-apple-wrapper', { wrapper: { url: PUBLIC_URL } });
    } catch {}
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

if (!hasTls) {
    console.warn('[decryptor] TLS files not found — Bearer authentication is active, but HTTP traffic can still be sniffed. Run setup.sh or provide TLS_CERT_FILE/TLS_KEY_FILE.');
}
