// Risk engine: rates findings, applies Mosca's rule, builds the scenario matrix and the plan.
import { RULES, SEVERITIES } from './rules.js';

export const SCENARIOS = {
    quantum: 'A large quantum computer (Shor) breaks RSA and elliptic curves',
    factoring: 'A practical classical factoring break (RSA only)',
    dlog: 'A practical classical discrete-logarithm break (elliptic curves only)',
    classical: 'Already weak today, no breakthrough needed',
};

const rank = (s) => SEVERITIES.indexOf(s);
const bump = (s) => SEVERITIES[Math.min(rank(s) + 1, SEVERITIES.length - 1)];

/**
 * Mosca's rule: if the time data must stay secret (x) plus the time to migrate (y) is longer
 * than the time until a quantum computer exists (z), recorded data is at risk. Nobody knows z,
 * so the default planning horizon is NIST's disallow date (IR 8547: quantum-vulnerable
 * algorithms disallowed after 2035). All three are inputs, not predictions.
 */
export function mosca({ shelfLifeYears = 5, migrationYears = 3, horizonYear = 2035, now = new Date() } = {}) {
    for (const [k, v, max] of [['shelfLifeYears', shelfLifeYears, 200], ['migrationYears', migrationYears, 100]]) {
        if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > max) throw new Error(`${k} must be a number from 0 to ${max} (got ${v}).`);
    }
    if (!Number.isInteger(horizonYear) || horizonYear < 2000 || horizonYear > 2200) throw new Error(`horizonYear must be a year such as 2035 (got ${horizonYear}).`);
    const yearsToHorizon = horizonYear - now.getUTCFullYear();
    const total = shelfLifeYears + migrationYears;
    return { shelfLifeYears, migrationYears, horizonYear, yearsToHorizon, total, atRisk: total > yearsToHorizon };
}

/** Attach rule data and a final severity to raw findings. */
export function rate(rawFindings, moscaResult) {
    return rawFindings.map((f) => {
        const rule = RULES[f.rule];
        if (!rule) throw new Error(`Unknown rule id: ${f.rule}`);
        let severity = rule.severity;
        const notes = [];
        if (rule.harvest && rule.breaks.includes('quantum') && moscaResult.atRisk && rank(severity) >= rank('low')) {
            severity = bump(severity);
            notes.push(`Raised one level by Mosca's rule: shelf life ${moscaResult.shelfLifeYears} + migration ${moscaResult.migrationYears} = ${moscaResult.total} years, more than the ${moscaResult.yearsToHorizon} years to ${moscaResult.horizonYear}.`);
        }
        return { ...f, ...rule, id: f.rule, severity, notes };
    }).sort((a, b) => rank(b.severity) - rank(a.severity) || a.id.localeCompare(b.id));
}

/** For each scenario, which findings it defeats. */
export function scenarioMatrix(findings) {
    const out = {};
    for (const key of Object.keys(SCENARIOS)) {
        const hit = findings.filter((f) => f.breaks.includes(key));
        out[key] = {
            description: SCENARIOS[key],
            exposures: hit.length,
            recordedDataExposed: hit.filter((f) => f.harvest).length,
            forgeryOrImpersonation: hit.filter((f) => !f.harvest).length,
            findings: [...new Set(hit.map((f) => f.id))],
        };
    }
    return out;
}

const PHASE_ORDER = { now: 0, next: 1, planned: 2 };
const EFFORT_ORDER = { none: 0, low: 1, medium: 2, high: 3 };

/** One plan item per rule, listing every affected target, ordered by urgency. */
export function mitigationPlan(findings) {
    const byRule = new Map();
    for (const f of findings) {
        if (!f.mitigation.length) continue;
        const item = byRule.get(f.id) || { id: f.id, title: f.title, severity: f.severity, effort: f.effort, targets: [], steps: f.mitigation };
        if (rank(f.severity) > rank(item.severity)) item.severity = f.severity;
        if (!item.targets.includes(f.target)) item.targets.push(f.target);
        byRule.set(f.id, item);
    }
    const firstPhase = (it) => Math.min(...it.steps.map(([p]) => PHASE_ORDER[p] ?? 3));
    return [...byRule.values()].sort((a, b) =>
        rank(b.severity) - rank(a.severity) || firstPhase(a) - firstPhase(b) || EFFORT_ORDER[a.effort] - EFFORT_ORDER[b.effort]);
}

export function overall(findings) {
    const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
    for (const f of findings) counts[f.severity] += 1;
    const worst = [...SEVERITIES].reverse().find((s) => counts[s] > 0) || 'info';
    return { counts, worst };
}
