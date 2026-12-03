// Azure scanner (experimental). READ-ONLY: it runs only "az ... list" and "az ... show".
// Covers Application Gateway SSL policy, Front Door custom domains, Storage and App Service
// minimum TLS, Azure SQL, PostgreSQL and MySQL flexible servers, and Key Vault key and
// certificate types. Each section fails soft with a note.
import { runCli, mapLimit, sectionRunner, checkArgs } from './cli-runner.js';
import { base64urlBits } from './scan-jwks.js';

// Exactly these reads. Anything else is refused before it reaches the az CLI.
const AZ_COMMANDS = new Set([
    'account show', 'network application-gateway list', 'afd profile list', 'afd custom-domain list',
    'storage account list', 'webapp list', 'webapp config show', 'sql server list',
    'postgres flexible-server list', 'postgres flexible-server parameter show',
    'mysql flexible-server list', 'mysql flexible-server parameter show',
    'keyvault list', 'keyvault key list', 'keyvault key show', 'keyvault certificate list', 'keyvault certificate show',
]);
const AZ_FLAGS = { '--name': false, '--resource-group': false, '--server-name': false, '--profile-name': false, '--vault-name': false };

export function makeAz({ subscription } = {}) {
    return function az(args) {
        const problem = checkArgs(args, AZ_COMMANDS, AZ_FLAGS);
        if (problem) return Promise.reject(new Error(`refusing az call (${problem})`));
        // Never let az install a CLI extension on its own, and keep warnings out of the JSON.
        return runCli('az', [...args, '--output', 'json', ...(subscription ? ['--subscription', subscription] : [])], { windowsCmd: true, env: { AZURE_EXTENSION_USE_DYNAMIC_INSTALL: 'no', AZURE_CORE_ONLY_SHOW_ERRORS: 'true' } });
    };
}

// Minimum TLS per Microsoft's predefined-policy table: 20150501 is 1.0, 20170401 is 1.1;
// 20170401S, 20220101 and 20220101S are 1.2, so they are not flagged.
const OLD_APPGW_POLICY = /^AppGwSslPolicy(20150501|20170401)$/;
/** True for TLS 1.0 / 1.1 in any Azure spelling: TLS1_0, TLSv1_1, TLS10, 1.0, TLSv1, TLSv1.1. */
export const oldTls = (v) => /^(ssl3|(tls)?v?1[01]?)$/.test(String(v || '').toLowerCase().replace(/[^a-z0-9]/g, ''));
const anyOldTls = (list) => String(list || '').split(/[,\s]+/).some(oldTls);
const PER_VAULT_CAP = 200;

/** RSA modulus size from a JWK "n" (base64url), exact to the bit. */
const modulusBits = (n) => base64urlBits(n);

export async function scanAzure({ subscription, az = makeAz({ subscription }) } = {}) {
    const out = { findings: [], inventory: [], notes: [] };
    const section = sectionRunner(out, 'Azure');
    const add = (rule, target, evidence) => out.findings.push({ rule, target, source: 'azure', evidence });
    const list = async (args) => { const r = await az(args); return Array.isArray(r) ? r : []; };
    // One unreadable item (a key you may not read, a deleted app) must not hide the others:
    // count the failures and write one note per group.
    const failures = (where, what) => {
        let n = 0, first = '';
        return {
            add: (_item, e) => { n += 1; if (!first) first = e.message; },
            flush: () => { if (n) out.notes.push(`Azure ${where}: ${n} ${what}(s) could not be read (${first}).`); },
        };
    };

    try {
        const acct = await az(['account', 'show']);
        const sub = String(acct?.id || '?').replace(/^(.{4}).*(.{4})$/, '$1...$2');
        out.notes.push(`Azure subscription ${sub}. Read-only list/show calls only. Experimental check.`);
    } catch (e) {
        out.notes.push(`Azure: not scanned (${e.message}). Run "az login" and check the subscription.`);
        return out;
    }

    await section('Application Gateways', async () => {
        for (const g of await list(['network', 'application-gateway', 'list'])) {
            const p = g.sslPolicy || {};
            const target = `application-gateway ${g.name}`;
            if (!g.sslPolicy) out.notes.push(`${target}: no SSL policy set; the default depends on the API version it was created with (older gateways get AppGwSslPolicy20150501, TLS 1.0). Set a policy explicitly.`);
            else if (OLD_APPGW_POLICY.test(p.policyName || '') || oldTls(p.minProtocolVersion)) add('AZURE_TLS_OLD', target, `SSL policy ${p.policyName || p.policyType} (minimum ${p.minProtocolVersion || 'TLSv1_0/1_1 by policy'}).`);
            out.inventory.push({ asset: target, kind: 'azure-app-gateway', sslPolicy: p.policyName || p.policyType || '(default)', minProtocol: p.minProtocolVersion || '(policy default)' });
        }
    });

    await section('Front Door custom domains', async () => {
        // Recent Azure CLI versions ship Front Door commands as an extension. The scanner never
        // installs one by itself, so say exactly what to add.
        let profiles;
        try { profiles = await list(['afd', 'profile', 'list']); } catch (e) {
            if (/not recognized|extension/i.test(e.message)) {
                out.notes.push('Azure Front Door: not checked. It needs the Azure CLI "front-door" extension. Add it with: az extension add --name front-door, then run the scan again.');
                return;
            }
            throw e;
        }
        for (const prof of profiles) {
            for (const d of await list(['afd', 'custom-domain', 'list', '--profile-name', prof.name, '--resource-group', prof.resourceGroup])) {
                const min = d.tlsSettings?.minimumTlsVersion;
                const target = `front-door ${prof.name} ${d.hostName || d.name}`;
                if (oldTls(min)) add('AZURE_TLS_OLD', target, `Custom domain minimum TLS ${min}.`);
                out.inventory.push({ asset: target, kind: 'azure-front-door-domain', minTls: min || '?', certificateType: d.tlsSettings?.certificateType || '?' });
            }
        }
    });

    await section('Storage accounts', async () => {
        for (const s of await list(['storage', 'account', 'list'])) {
            const target = `storage ${s.name}`;
            if (oldTls(s.minimumTlsVersion)) add('AZURE_TLS_OLD', target, `minimumTlsVersion ${s.minimumTlsVersion}.`);
            out.inventory.push({ asset: target, kind: 'azure-storage', minTls: s.minimumTlsVersion || '(not set)' });
        }
    });

    await section('App Service apps', async () => {
        const apps = await list(['webapp', 'list']);
        const failed = failures('App Service', 'app');
        await mapLimit(apps.slice(0, 200), 6, async (a) => {
            const cfg = await az(['webapp', 'config', 'show', '--name', a.name, '--resource-group', a.resourceGroup]);
            const target = `webapp ${a.name}`;
            const weak = ['minTlsVersion', 'scmMinTlsVersion'].filter((k) => oldTls(cfg?.[k]));
            if (weak.length) add('AZURE_TLS_OLD', target, weak.map((k) => `${k} ${cfg[k]}`).join(', ') + '.');
            out.inventory.push({ asset: target, kind: 'azure-webapp', minTls: cfg?.minTlsVersion || '?' });
        }, failed.add);
        failed.flush();
        if (apps.length > 200) out.notes.push(`Azure: ${apps.length} web apps; only the first 200 were checked.`);
    });

    await section('Azure SQL servers', async () => {
        for (const s of await list(['sql', 'server', 'list'])) {
            const target = `sql-server ${s.name}`;
            if (oldTls(s.minimalTlsVersion)) add('AZURE_TLS_OLD', target, `minimalTlsVersion ${s.minimalTlsVersion}.`);
            out.inventory.push({ asset: target, kind: 'azure-sql', minTls: s.minimalTlsVersion || '(not set)' });
        }
    });

    for (const [engine, tlsParam] of [['postgres', 'ssl_min_protocol_version'], ['mysql', 'tls_version']]) {
        await section(`${engine} flexible servers`, async () => {
            for (const s of await list([engine, 'flexible-server', 'list'])) {
                const target = `${engine}-flexible ${s.name}`;
                const param = async (name) => (await az([engine, 'flexible-server', 'parameter', 'show', '--resource-group', s.resourceGroup, '--server-name', s.name, '--name', name]))?.value;
                const secure = await param('require_secure_transport').catch(() => null);
                const tls = await param(tlsParam).catch(() => null);
                if (/^(off|0|false)$/i.test(String(secure))) add('SQL_TLS_NOT_REQUIRED', target, 'require_secure_transport is OFF.');
                if (anyOldTls(tls)) add('AZURE_TLS_OLD', target, `${tlsParam} ${tls}.`);
                out.inventory.push({ asset: target, kind: `azure-${engine}`, requireSecureTransport: secure ?? '?', tls: tls ?? '?' });
            }
        });
    }

    await section('Key Vault', async () => {
        for (const v of await list(['keyvault', 'list'])) {
            const vault = v.name;
            if (typeof vault !== 'string' || !vault) continue;
            const keys = (await list(['keyvault', 'key', 'list', '--vault-name', vault]).catch((e) => { out.notes.push(`Azure Key Vault ${vault}: keys not listed (${e.message}).`); return []; })).filter((k) => !k.managed);
            const keyFail = failures(`Key Vault ${vault}`, 'key');
            await mapLimit(keys.slice(0, PER_VAULT_CAP), 6, async (k) => {
                const name = k.name || String(k.kid).split('/').filter(Boolean)[3];
                const full = await az(['keyvault', 'key', 'show', '--vault-name', vault, '--name', name]);
                const kty = full?.key?.kty || '?';
                const bits = /^RSA/.test(kty) ? modulusBits(full.key.n) : null;
                const target = `keyvault ${vault} key ${name}`;
                if (/^RSA/.test(kty)) add('AZURE_KEY_RSA', target, `Key type ${kty}${bits ? `, ${bits} bits` : ''}.`);
                out.inventory.push({ asset: target, kind: 'azure-key', keyType: kty, bits, curve: full?.key?.crv || null });
            }, keyFail.add);
            keyFail.flush();
            const certs = await list(['keyvault', 'certificate', 'list', '--vault-name', vault]).catch((e) => { out.notes.push(`Azure Key Vault ${vault}: certificates not listed (${e.message}).`); return []; });
            const certFail = failures(`Key Vault ${vault}`, 'certificate');
            await mapLimit(certs.slice(0, PER_VAULT_CAP), 6, async (c) => {
                const name = c.name || String(c.id).split('/').filter(Boolean)[3];
                const full = await az(['keyvault', 'certificate', 'show', '--vault-name', vault, '--name', name]);
                const kp = full?.policy?.keyProperties || {};
                const target = `keyvault ${vault} certificate ${name}`;
                if (/^RSA/.test(kp.keyType || '')) add('AZURE_KEY_RSA', target, `Certificate key type ${kp.keyType}, ${kp.keySize || '?'} bits.`);
                out.inventory.push({ asset: target, kind: 'azure-certificate', keyType: kp.keyType || '?', bits: kp.keySize || null, curve: kp.curve || null });
            }, certFail.add);
            certFail.flush();
            if (keys.length > PER_VAULT_CAP || certs.length > PER_VAULT_CAP) out.notes.push(`Azure Key Vault ${vault}: only the first ${PER_VAULT_CAP} keys and certificates were checked.`);
        }
    });
    return out;
}
