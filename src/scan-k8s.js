// Kubernetes scanner (experimental). READ-ONLY: it runs only "kubectl get" (and
// "kubectl config current-context"). It never reads Secrets, so private keys stay in the cluster.
// Checks cert-manager Certificates, the ingress-nginx controller ConfigMap, and lists TLS hosts
// on Ingress objects so you can probe them with the hosts check.
import { runCli, sectionRunner, checkArgs, redact } from './cli-runner.js';
import { rsaKxSuites } from './scan-web.js';

// Exactly these reads, nothing else. Secrets are not on the list, in any spelling.
const KUBECTL_COMMANDS = new Set([
    'config current-context',
    ...['certificates.cert-manager.io', 'issuers.cert-manager.io', 'clusterissuers.cert-manager.io', 'configmaps', 'ingress', 'ingresses', 'services', 'gateways.gateway.networking.k8s.io'].map((k) => `get ${k}`),
]);
const KUBECTL_FLAGS = { '--all-namespaces': true, '-A': true, '-n': false, '--namespace': false, '-l': false, '--selector': false };

export function makeKubectl({ context } = {}) {
    return function kubectl(args) {
        const problem = checkArgs(args, KUBECTL_COMMANDS, KUBECTL_FLAGS);
        if (problem) return Promise.reject(new Error(`refusing kubectl call (${problem})`));
        const json = args[0] === 'get';
        const full = [...args, ...(json ? ['-o', 'json'] : []), ...(context ? ['--context', context] : [])];
        return runCli('kubectl', full, { json });
    };
}

const LEGACY = /\b(SSLv3|TLSv1|TLSv1\.1)\b(?!\.)/;

export async function scanK8s({ context, kubectl = makeKubectl({ context }) } = {}) {
    const out = { findings: [], inventory: [], notes: [] };
    const section = sectionRunner(out, 'Kubernetes');
    const add = (rule, target, evidence) => out.findings.push({ rule, target, source: 'k8s', evidence });

    try {
        const ctx = await kubectl(['config', 'current-context']);
        out.notes.push(`Kubernetes context ${redact(ctx) || '(default)'}. Read-only "kubectl get" calls only; Secrets are never read. Experimental check.`);
    } catch (e) {
        out.notes.push(`Kubernetes: not scanned (${e.message}). Check kubectl and your kubeconfig.`);
        return out;
    }

    await section('cert-manager Certificates', async () => {
        let res;
        try { res = await kubectl(['get', 'certificates.cert-manager.io', '--all-namespaces']); } catch (e) {
            const msg = String(e.message).toLowerCase();
            if (msg.includes("doesn't have a resource type") || (msg.includes('resource type') && msg.includes('not found')) || msg.includes('the server could not find')) { out.notes.push('Kubernetes: cert-manager is not installed; no Certificate objects to check.'); return; }
            throw e;
        }
        for (const c of res?.items || []) {
            const pk = c.spec?.privateKey || {};
            const alg = pk.algorithm || 'RSA';
            const size = pk.size || (alg === 'RSA' ? 2048 : alg === 'ECDSA' ? 256 : null);
            const target = `certificate ${c.metadata?.namespace}/${c.metadata?.name}`;
            if (alg === 'RSA') add('K8S_CERT_RSA', target, `privateKey.algorithm ${pk.algorithm ? 'RSA' : 'not set (cert-manager default RSA)'}, ${size} bits; DNS names ${(c.spec?.dnsNames || []).slice(0, 3).join(', ') || '-'}.`);
            out.inventory.push({ asset: target, kind: 'k8s-certificate', algorithm: alg, size, issuer: c.spec?.issuerRef?.name || '?', rotationPolicy: pk.rotationPolicy || '(default)' });
        }
    });

    await section('ingress-nginx ConfigMap', async () => {
        const res = await kubectl(['get', 'configmaps', '--all-namespaces', '-l', 'app.kubernetes.io/name=ingress-nginx']);
        const maps = (res?.items || []).filter((m) => /controller/.test(m.metadata?.name || '') || ['ssl-protocols', 'ssl-ciphers', 'ssl-ecdh-curve'].some((k) => m.data?.[k] != null));
        if (!maps.length) { out.notes.push('Kubernetes: no ingress-nginx controller ConfigMap found (label app.kubernetes.io/name=ingress-nginx).'); return; }
        for (const m of maps) {
            const d = m.data || {};
            const target = `configmap ${m.metadata.namespace}/${m.metadata.name}`;
            const problems = [];
            if (d['ssl-protocols'] && LEGACY.test(d['ssl-protocols'])) problems.push(`ssl-protocols "${d['ssl-protocols']}" enables legacy TLS`);
            if (d['ssl-ecdh-curve'] && !/^auto$/i.test(d['ssl-ecdh-curve'].trim()) && !/X25519MLKEM768/i.test(d['ssl-ecdh-curve'])) problems.push(`ssl-ecdh-curve "${d['ssl-ecdh-curve']}" pins groups without X25519MLKEM768`);
            const rsa = d['ssl-ciphers'] ? rsaKxSuites(d['ssl-ciphers']) : [];
            if (rsa.length) problems.push(`ssl-ciphers allow RSA key transport (${rsa.slice(0, 3).join(', ')})`);
            if (problems.length) add('K8S_INGRESS_TLS', target, `${problems.join('; ')}.`);
            out.inventory.push({ asset: target, kind: 'ingress-nginx-config', sslProtocols: d['ssl-protocols'] || '(default TLSv1.2 TLSv1.3)', sslEcdhCurve: d['ssl-ecdh-curve'] || '(default auto)' });
        }
        out.notes.push('Kubernetes: ingress-nginx can only offer X25519MLKEM768 when its image is built with OpenSSL 3.5 or later. Probe the ingress hosts with the hosts check to confirm.');
    });

    await section('Ingress TLS hosts', async () => {
        const res = await kubectl(['get', 'ingress', '--all-namespaces']);
        const hosts = [...new Set((res?.items || []).flatMap((i) => (i.spec?.tls || []).flatMap((t) => t.hosts || [])))];
        if (hosts.length) {
            out.inventory.push({ asset: 'ingress TLS hosts', kind: 'k8s-ingress', count: hosts.length, hosts: hosts.slice(0, 20).join(', ') });
            out.notes.push(`Kubernetes: ${hosts.length} TLS host(s) on Ingress objects. Probe them with: pqc-check hosts ${hosts.slice(0, 5).join(' ')}${hosts.length > 5 ? ' ...' : ''}`);
        }
    });
    return out;
}
