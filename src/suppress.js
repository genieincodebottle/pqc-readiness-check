// Stable finding fingerprints, the .pqcignore file and baseline comparison.
//
// A fingerprint is a hash of the rule id and the target, so it survives line moves, reordering
// and re-runs on another machine (paths under the working folder are made relative first).
//
// .pqcignore, one entry per line:
//   RULE_ID                                  the rule everywhere
//   RULE_ID  target-pattern                  the rule on matching targets (* any text, ? one character)
//   *        target-pattern                  every rule on matching targets
//   fp:0123456789abcdef                      one exact finding, by fingerprint
//   ... until=2027-06-30                     optional expiry; after it the finding is active again
//   ... # reason                             optional, shown in the report
import { createHash } from 'node:crypto';
import { RULES } from './rules.js';
import { globMatch } from './text.js';

function normTarget(target, cwd = process.cwd()) {
    let t = String(target ?? '').replace(/\\/g, '/');
    const base = cwd.replace(/\\/g, '/').replace(/\/$/, '');
    if (t.toLowerCase().startsWith(`${base.toLowerCase()}/`)) t = t.slice(base.length + 1);
    return t.replace(/^\.\//, '');
}

/** 16 hex characters identifying a finding: rule id plus normalised target. */
export function fingerprint(finding, { cwd } = {}) {
    const rule = finding.id || finding.rule;
    // fpKey tells apart findings with the same rule and target (two certificates on one host).
    const key = finding.fpKey ? `\n${finding.fpKey}` : '';
    return createHash('sha256').update(`${rule}\n${normTarget(finding.target, cwd)}${key}`).digest('hex').slice(0, 16);
}

/** A real calendar date: rejects 2027-02-30, which Date.parse would quietly roll over. */
const isRealDate = (d) => { const t = Date.parse(`${d}T00:00:00Z`); return !Number.isNaN(t) && new Date(t).toISOString().slice(0, 10) === d; };

/** Parse .pqcignore text. Returns { entries, errors }; errors name the line so typos are caught. */
export function parseIgnore(text) {
    const entries = [], errors = [];
    String(text ?? '').replace(/^﻿/, '').split(/\r?\n/).forEach((raw, i) => {
        const line = i + 1;
        const hash = raw.search(/(^|\s)#/);
        const reason = hash >= 0 ? raw.slice(hash).replace(/^\s*#\s*/, '').trim() : '';
        const body = (hash >= 0 ? raw.slice(0, hash) : raw).trim();
        if (!body) return;
        const tokens = body.split(/\s+/);
        let until = null;
        const rest = tokens.filter((t) => {
            const m = /^until=(\d{4}-\d{2}-\d{2})$/.exec(t);
            if (m) { until = m[1]; return false; }
            return true;
        });
        if (until && !isRealDate(until)) { errors.push(`line ${line}: bad date in until=${until}`); return; }
        if (tokens.some((t) => /^until=/.test(t)) && !until) { errors.push(`line ${line}: until= needs a date like 2027-06-30`); return; }
        const [rule, target, ...extra] = rest;
        if (!rule) { errors.push(`line ${line}: missing rule id`); return; }
        if (extra.length) { errors.push(`line ${line}: too many fields (quote nothing; use * for spaces in a target)`); return; }
        if (/^fp:/i.test(rule) && !/^fp:[0-9a-f]{16}$/i.test(rule)) { errors.push(`line ${line}: a fingerprint is fp: plus 16 hex characters, as printed in the report`); return; }
        const fp = /^fp:([0-9a-f]{16})$/i.exec(rule);
        if (fp) { if (target) { errors.push(`line ${line}: a fingerprint entry takes no target`); return; } entries.push({ line, fingerprint: fp[1].toLowerCase(), until, reason }); return; }
        if (rule !== '*' && !RULES[rule]) { errors.push(`line ${line}: unknown rule id ${rule}`); return; }
        if (rule === '*' && (!target || /^\*+$/.test(target))) { errors.push(`line ${line}: "*" needs a narrower target pattern, or it would hide every finding`); return; }
        if (target && target.length > 512) { errors.push(`line ${line}: target pattern longer than 512 characters`); return; }
        entries.push({ line, rule, target: target || null, until, reason });
    });
    return { entries, errors };
}

/**
 * Split findings into active and suppressed. Expired entries do not apply. Returns
 * { active, suppressed, expired, unused } where expired and unused are entries, for notes.
 */
export function applySuppressions(findings, entries, { now = new Date(), cwd } = {}) {
    const today = now.toISOString().slice(0, 10);
    const live = entries.filter((e) => !e.until || e.until >= today);
    const used = new Set();
    const active = [], suppressed = [];
    for (const f of findings) {
        const fp = f.fingerprint || fingerprint(f, { cwd });
        // A pattern may name the target as reported, or (for code) the file path from the working folder.
        const forms = [...new Set([normTarget(f.target, cwd), String(f.target), f.file].filter(Boolean))];
        const matches = (glob) => forms.some((x) => globMatch(glob, x, { ignoreCase: true }));
        const hit = live.find((e) => (e.fingerprint ? e.fingerprint === fp : (e.rule === '*' || e.rule === f.id) && (!e.target || matches(e.target))));
        if (hit) { used.add(hit); suppressed.push({ ...f, suppressedBy: { line: hit.line, reason: hit.reason || null, until: hit.until } }); }
        else active.push(f);
    }
    return { active, suppressed, expired: entries.filter((e) => e.until && e.until < today), unused: live.filter((e) => !used.has(e)) };
}

/** Mark each finding new or unchanged against an earlier JSON report; count the fixed ones. */
export function compareBaseline(findings, baseline, { cwd, suppressed = [] } = {}) {
    if (!baseline || !Array.isArray(baseline.findings)) throw new Error('baseline must be a pqc-readiness-check JSON report (it has no findings list).');
    const fpOf = (f) => f.fingerprint || fingerprint(f, { cwd });
    const before = new Set(baseline.findings.map(fpOf));
    const beforeReal = new Set(baseline.findings.filter((f) => f.severity !== 'info').map(fpOf));
    // A suppressed finding still exists, so it is not counted as fixed.
    const now = new Set(suppressed.map(fpOf));
    const marked = findings.map((f) => { now.add(f.fingerprint); return { ...f, baselineState: before.has(f.fingerprint) ? 'unchanged' : 'new' }; });
    return {
        findings: marked,
        summary: {
            generatedAt: baseline.generatedAt || null,
            new: marked.filter((f) => f.baselineState === 'new' && f.severity !== 'info').length,
            unchanged: marked.filter((f) => f.baselineState === 'unchanged' && f.severity !== 'info').length,
            fixed: [...beforeReal].filter((fp) => !now.has(fp)).length,
        },
    };
}
