// GCP scanner (experimental). READ-ONLY: it runs only "gcloud ... list", "describe" and
// "kms inventory list-keys". Covers load balancer SSL policies and the proxies that use them,
// Compute SSL certificates, Cloud KMS key algorithms and Cloud SQL TLS enforcement.
import { X509Certificate } from 'node:crypto';
import { runCli, sectionRunner, checkArgs, mapLimit } from './cli-runner.js';

// Exactly these reads. Anything else is refused before it reaches the gcloud CLI.
const GCLOUD_COMMANDS = new Set([
    'config get-value project', 'compute ssl-policies list', 'compute target-https-proxies list', 'compute target-ssl-proxies list',
    'compute ssl-certificates list', 'kms inventory list-keys', 'sql instances list', 'services list',
    'kms locations list', 'kms keyrings list', 'kms keys list',
]);
const GCLOUD_FLAGS = { '--enabled': true, '--location': false, '--keyring': false };

export function makeGcloud({ project } = {}) {
    if (project != null && !/^[a-z][a-z0-9-]{4,28}[a-z0-9]$|^[a-z0-9.-]+:[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(String(project))) {
        throw new Error(`"${project}" is not a GCP project id (6 to 30 lowercase letters, digits and hyphens).`);
    }
    return function gcloud(args) {
        const problem = checkArgs(args, GCLOUD_COMMANDS, GCLOUD_FLAGS);
        if (problem) return Promise.reject(new Error(`refusing gcloud call (${problem})`));
        // No prompts: gcloud must never be able to "enable an API and retry" on our behalf.
        return runCli('gcloud', [...args, '--format=json', ...(project ? [`--project=${project}`] : [])], { windowsCmd: true, env: { CLOUDSDK_CORE_DISABLE_PROMPTS: '1' } });
    };
}

const OLD_TLS = /^TLS_1_[01]$/;

/** Pure: key type of a PEM certificate chain's leaf, or null. */
export function certKey(pem) {
    try {
        const leaf = String(pem).split(/(?=-----BEGIN CERTIFICATE-----)/)[0];
        const k = new X509Certificate(leaf).publicKey;
        const d = k.asymmetricKeyDetails || {};
        return { type: k.asymmetricKeyType, bits: d.modulusLength || null, curve: d.namedCurve || null };
    } catch { return null; }
}

/** Pure: 'rsa' | 'ec' | 'pq' | 'symmetric' | 'other' for a Cloud KMS algorithm name. */
export function kmsFamily(alg) {
    const a = String(alg || '');
    if (/^RSA_/.test(a)) return 'rsa';
    if (/^(EC_SIGN|EC_)/.test(a)) return 'ec';
    if (/^(PQ_|ML_KEM|KEM_XWING|SLH_DSA|ML_DSA)/.test(a)) return 'pq';
    if (/^(GOOGLE_SYMMETRIC|AES_|HMAC_|EXTERNAL_SYMMETRIC)/.test(a)) return 'symmetric';
    return 'other';
}

export async function scanGcp({ project, gcloud = makeGcloud({ project }) } = {}) {
    const out = { findings: [], inventory: [], notes: [] };
    const section = sectionRunner(out, 'GCP');
    const add = (rule, target, evidence) => out.findings.push({ rule, target, source: 'gcp', evidence });
    const list = async (args) => { const r = await gcloud(args); return Array.isArray(r) ? r : []; };

    try {
        const p = project || await gcloud(['config', 'get-value', 'project']);
        if (!p) throw new Error('no project set; pass --project or run "gcloud config set project <id>"');
        out.notes.push(`GCP project ${p}. Read-only list/describe calls only. Experimental check.`);
    } catch (e) {
        out.notes.push(`GCP: not scanned (${e.message}). Run "gcloud auth login" and set a project.`);
        return out;
    }

    // Which APIs are on decides what can exist: no Compute API means no load balancers, and so on.
    // KMS needs care: keys can exist (cloudkms on) while the inventory API that lists them is off.
    let enabled = null;
    try {
        const svc = await gcloud(['services', 'list', '--enabled']);
        if (Array.isArray(svc)) enabled = new Set(svc.map((s) => s?.config?.name || String(s?.name || '').split('/').pop()).filter(Boolean));
    } catch (e) { out.notes.push(`GCP: could not list enabled APIs (${e.message}); every section is tried.`); }
    const off = (api) => enabled !== null && !enabled.has(api);
    const needs = async (api, title, what, name, fn) => {
        if (off(api)) { out.notes.push(`GCP ${name}: the ${title} API is not enabled in this project, so it has no ${what} to check.`); return; }
        await section(name, fn);
    };

    await needs('compute.googleapis.com', 'Compute Engine', 'load balancer SSL policies or proxies', 'SSL policies and proxies', async () => {
        const policies = new Map();
        for (const p of await list(['compute', 'ssl-policies', 'list'])) {
            policies.set(p.selfLink, p);
            if (OLD_TLS.test(p.minTlsVersion || 'TLS_1_0')) add('GCP_TLS_OLD', `ssl-policy ${p.name}`, `minTlsVersion ${p.minTlsVersion || 'TLS_1_0 (default)'}, profile ${p.profile || '?'}.`);
            out.inventory.push({ asset: `ssl-policy ${p.name}`, kind: 'gcp-ssl-policy', minTls: p.minTlsVersion || 'TLS_1_0', profile: p.profile || '?' });
        }
        for (const kind of ['target-https-proxies', 'target-ssl-proxies']) {
            for (const px of await list(['compute', kind, 'list'])) {
                const target = `${kind.replace('target-', '').replace(/-proxies$/, '')}-proxy ${px.name}`;
                if (!px.sslPolicy) add('GCP_TLS_OLD', target, 'No SSL policy attached; the GCP default policy allows TLS 1.0 and 1.1.');
                out.inventory.push({ asset: target, kind: 'gcp-proxy', sslPolicy: px.sslPolicy ? px.sslPolicy.split('/').pop() : '(default)' });
            }
        }
    });

    await needs('compute.googleapis.com', 'Compute Engine', 'SSL certificates', 'SSL certificates', async () => {
        for (const c of await list(['compute', 'ssl-certificates', 'list'])) {
            const target = `ssl-certificate ${c.name}`;
            const key = c.certificate ? certKey(c.certificate) : null;
            if (key?.type === 'rsa') add('GCP_KEY_RSA', target, `${c.type || ''} certificate with an RSA ${key.bits || '?'}-bit key; domains ${(c.subjectAlternativeNames || c.managed?.domains || []).slice(0, 3).join(', ') || '-'}.`.trim());
            if (!key) out.notes.push(`${target}: certificate not yet issued or unreadable; key type not checked.`);
            out.inventory.push({ asset: target, kind: 'gcp-ssl-certificate', type: c.type || '?', keyType: key?.type || '?', bits: key?.bits || null, curve: key?.curve || null });
        }
        out.notes.push('GCP: Certificate Manager certificates are not checked yet. Probe your load balancer hosts with the hosts check to see the served key.');
    });

    // Without the inventory API, walk locations -> key rings -> keys with plain list calls.
    const walkKms = async () => {
        const locations = (await list(['kms', 'locations', 'list'])).map((l) => l.locationId).filter((l) => typeof l === 'string');
        const keys = [];
        let failed = 0, firstError = '';
        const fail = (_x, e) => { failed += 1; if (!firstError) firstError = e.message; };
        const rings = (await mapLimit(locations, 8, async (loc) => (await list(['kms', 'keyrings', 'list', '--location', loc])).map((r) => ({ loc, ring: String(r.name).split('/').pop() })), fail)).flat().filter(Boolean);
        await mapLimit(rings, 8, async ({ loc, ring }) => { keys.push(...await list(['kms', 'keys', 'list', '--location', loc, '--keyring', ring])); }, fail);
        if (failed) out.notes.push(`GCP Cloud KMS keys: ${failed} location(s) or key ring(s) could not be read (${firstError}).`);
        out.notes.push(`GCP Cloud KMS keys: listed through ${locations.length} location(s) and ${rings.length} key ring(s), because the KMS Inventory API is not enabled.`);
        return keys;
    };

    if (off('cloudkms.googleapis.com')) out.notes.push('GCP Cloud KMS keys: the Cloud KMS API is not enabled in this project, so it has no KMS keys to check.');
    else await section('Cloud KMS keys', async () => {
        const keys = off('kmsinventory.googleapis.com') ? await walkKms() : await list(['kms', 'inventory', 'list-keys']);
        for (const k of keys) {
            const alg = k.primary?.algorithm || k.versionTemplate?.algorithm || '?';
            const fam = kmsFamily(alg);
            const target = `kms ${String(k.name).replace(/^projects\/[^/]+\//, '')}`;
            if (fam === 'rsa') add('GCP_KEY_RSA', target, `Algorithm ${alg}, purpose ${k.purpose || '?'}.`);
            out.inventory.push({ asset: target, kind: 'gcp-kms-key', algorithm: alg, family: fam, purpose: k.purpose || '?', protection: k.versionTemplate?.protectionLevel || '?' });
        }
    });

    await needs('sqladmin.googleapis.com', 'Cloud SQL Admin', 'Cloud SQL instances', 'Cloud SQL instances', async () => {
        for (const i of await list(['sql', 'instances', 'list'])) {
            const ip = i.settings?.ipConfiguration || {};
            const mode = ip.sslMode || (ip.requireSsl ? 'ENCRYPTED_ONLY (requireSsl)' : 'ALLOW_UNENCRYPTED_AND_ENCRYPTED');
            const target = `cloudsql ${i.name}`;
            if (/^ALLOW_UNENCRYPTED/.test(mode)) add('SQL_TLS_NOT_REQUIRED', target, `sslMode ${mode}${ip.sslMode ? '' : ' (not set)'}.`);
            out.inventory.push({ asset: target, kind: 'gcp-cloudsql', engine: i.databaseVersion || '?', sslMode: mode });
        }
    });
    return out;
}
