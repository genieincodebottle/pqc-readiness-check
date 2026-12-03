import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mosca, rate, scenarioMatrix, mitigationPlan, overall } from '../src/risk.js';
import { buildJson, buildMarkdown } from '../src/report.js';

function sample() {
    const m = mosca({ shelfLifeYears: 10, migrationYears: 3, now: new Date('2026-12-01') });
    const findings = rate([
        { rule: 'TLS_RSA_KEY_TRANSPORT', target: 'old.example:443', evidence: 'Accepted TLS_RSA_WITH_AES_128_GCM_SHA256.' },
        { rule: 'CERT_RSA', target: 'old.example:443', evidence: 'Leaf key RSA 2048.' },
        { rule: 'TLS_HYBRID_OK', target: 'new.example:443', evidence: 'Handshake succeeded.' },
    ], m);
    return buildJson({
        inputs: { hosts: ['old.example', 'new.example'], code: [], nginx: false, aws: null },
        mosca: m, summary: overall(findings), scenarios: scenarioMatrix(findings), plan: mitigationPlan(findings),
        findings, inventory: [{ asset: 'old.example:443', kind: 'tls-endpoint', hybridKeyExchange: false }], notes: ['note one'],
        runtime: { node: '22.0.0', openssl: '3.5.0' },
    });
}

test('markdown has every section and orders the plan by severity', () => {
    const md = buildMarkdown(sample());
    for (const h of ['## Summary', '## What breaks under each scenario', "## Mosca's rule", '## Mitigation plan', '## Findings', '## Inventory', '## Notes and limits', '## References']) {
        assert.ok(md.includes(h), `missing ${h}`);
    }
    assert.match(md, /### 1\. \[CRITICAL\] Endpoint accepts RSA key transport/); // high, raised by Mosca
    assert.match(md, /Already in good shape/);
    assert.ok(!/\u2014/.test(md), 'no em dashes in the report');
});

test('untrusted text cannot inject HTML or break tables', () => {
    const r = sample();
    r.findings[0].evidence = 'line: <img src=x onerror=alert(1)> | pipe';
    r.findings[0].target = 'evil`target';
    r.inventory.push({ asset: 'a|b<script>', kind: 'tls-endpoint' });
    r.notes.push('<b>bold</b>');
    const md = buildMarkdown(r);
    assert.ok(!md.includes('<img') && !md.includes('<script>') && !md.includes('<b>'));
    assert.match(md, /&lt;img src=x/);
    assert.match(md, /`evil'target`/);
    assert.match(md, /a\\\|b&lt;script&gt;/);
});

test('json keeps findings, plan and scenarios', () => {
    const j = sample();
    assert.equal(j.summary.worst, 'critical');
    assert.equal(j.scenarios.factoring.recordedDataExposed, 1);
    assert.equal(j.plan[0].id, 'TLS_RSA_KEY_TRANSPORT');
});
