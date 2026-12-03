import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mosca, rate, scenarioMatrix, mitigationPlan, overall } from '../src/risk.js';

const now = new Date('2026-12-01T00:00:00Z');

test('mosca: x + y longer than the years to the horizon is at risk', () => {
    const m = mosca({ shelfLifeYears: 10, migrationYears: 3, horizonYear: 2035, now });
    assert.equal(m.yearsToHorizon, 9);
    assert.equal(m.total, 13);
    assert.equal(m.atRisk, true);
    assert.equal(mosca({ shelfLifeYears: 1, migrationYears: 2, horizonYear: 2035, now }).atRisk, false);
});

test('rate: harvest + quantum findings are raised one level only when Mosca says at risk', () => {
    const raw = [{ rule: 'TLS_NO_HYBRID_KEX', target: 'a' }, { rule: 'CERT_RSA', target: 'a' }];
    const risky = rate(raw, mosca({ shelfLifeYears: 10, migrationYears: 3, now }));
    assert.equal(risky.find((f) => f.id === 'TLS_NO_HYBRID_KEX').severity, 'high'); // medium -> high
    assert.equal(risky.find((f) => f.id === 'CERT_RSA').severity, 'medium'); // signatures never raised
    const calm = rate(raw, mosca({ shelfLifeYears: 1, migrationYears: 1, now }));
    assert.equal(calm.find((f) => f.id === 'TLS_NO_HYBRID_KEX').severity, 'medium');
});

test('rate: unknown rule ids fail loudly', () => {
    assert.throws(() => rate([{ rule: 'NOPE', target: 'x' }], mosca({ now })), /Unknown rule/);
});

test('scenario matrix: factoring breaks RSA findings, not elliptic-curve ones', () => {
    const f = rate([
        { rule: 'CERT_RSA', target: 'a' },
        { rule: 'CERT_ECDSA', target: 'b' },
        { rule: 'TLS_RSA_KEY_TRANSPORT', target: 'a' },
    ], mosca({ shelfLifeYears: 1, migrationYears: 1, now }));
    const s = scenarioMatrix(f);
    assert.deepEqual(s.factoring.findings.sort(), ['CERT_RSA', 'TLS_RSA_KEY_TRANSPORT']);
    assert.deepEqual(s.dlog.findings, ['CERT_ECDSA']);
    assert.equal(s.factoring.recordedDataExposed, 1);
    assert.equal(s.quantum.exposures, 3);
});

test('plan: one item per rule, highest severity first, targets merged', () => {
    const f = rate([
        { rule: 'CERT_RSA', target: 'a' }, { rule: 'CERT_RSA', target: 'b' },
        { rule: 'TLS_RSA_KEY_TRANSPORT', target: 'a' }, { rule: 'TLS_HYBRID_OK', target: 'c' },
    ], mosca({ shelfLifeYears: 1, migrationYears: 1, now }));
    const p = mitigationPlan(f);
    assert.equal(p[0].id, 'TLS_RSA_KEY_TRANSPORT');
    assert.deepEqual(p.find((x) => x.id === 'CERT_RSA').targets, ['a', 'b']);
    assert.ok(!p.some((x) => x.id === 'TLS_HYBRID_OK'), 'info findings with no steps are not plan items');
    assert.equal(overall(f).worst, 'high');
});
