// Linear-time text helpers. Scanners read untrusted text (server banners, config files), so
// comment stripping and cutting use indexOf instead of regular expressions such as /#.*$/,
// which can take quadratic time on crafted input.

/** Text before the first `ch`, or all of it. */
export function cutAt(s, ch) {
    const str = String(s ?? '');
    const i = str.indexOf(ch);
    return i < 0 ? str : str.slice(0, i);
}

/** Text before the first of several characters, e.g. cutAtAny(url, '/?#'). */
export function cutAtAny(s, chars) {
    const str = String(s ?? '');
    for (let i = 0; i < str.length; i++) if (chars.includes(str[i])) return str.slice(0, i);
    return str;
}

/** Remove a "# comment" that starts the line or follows whitespace (so "a#b" is kept). */
export function stripHashComment(s) {
    const str = String(s ?? '');
    for (let i = str.indexOf('#'); i >= 0; i = str.indexOf('#', i + 1)) {
        if (i === 0 || /\s/.test(str[i - 1])) return str.slice(0, i);
    }
    return str;
}

/**
 * Glob match without regular expressions, so a pattern like "*a*a*a*a*b" cannot take
 * exponential or polynomial-in-stars time. Dynamic programming over (pattern, text): at most
 * pattern length x text length steps, and both are capped.
 *   `**` any text, `*` any text (or, with slashStops, any text without "/"), `?` one character.
 */
export function globMatch(pattern, text, { slashStops = false, ignoreCase = false } = {}) {
    let p = String(pattern ?? '').slice(0, 512), t = String(text ?? '').slice(0, 8192);
    if (ignoreCase) { p = p.toLowerCase(); t = t.toLowerCase(); }
    // Tokens: '**' -> A (any), '*' -> S (star), '?' -> Q, else the literal character.
    const tok = [];
    for (let i = 0; i < p.length; i++) {
        if (p[i] === '*' && p[i + 1] === '*') { if (tok[tok.length - 1] !== 'A') tok.push('A'); i++; }
        else if (p[i] === '*') { const last = tok[tok.length - 1]; if (last !== 'S' && last !== 'A') tok.push('S'); }
        else if (p[i] === '?') tok.push('Q');
        else tok.push({ c: p[i] });
    }
    // prev[j]: tokens[0..i) match text[0..j)
    let prev = new Array(t.length + 1).fill(false);
    prev[0] = true;
    for (const k of tok) {
        const cur = new Array(t.length + 1).fill(false);
        if (k === 'A' || k === 'S') {
            const stopAtSlash = k === 'S' && slashStops;
            let reach = false;
            for (let j = 0; j <= t.length; j++) {
                if (prev[j]) reach = true;
                else if (stopAtSlash && j > 0 && t[j - 1] === '/') reach = false;
                cur[j] = reach;
            }
        } else {
            for (let j = 1; j <= t.length; j++) {
                if (!prev[j - 1]) continue;
                cur[j] = k === 'Q' ? !(slashStops && t[j - 1] === '/') : t[j - 1] === k.c;
            }
        }
        prev = cur;
    }
    return prev[t.length];
}

/**
 * Match "key = value" without backtracking: `keyRe` must match the key and "=" at the start
 * (anchored, no trailing greedy part). Returns { key match, value } or null.
 */
export function keyValue(line, keyRe) {
    const m = keyRe.exec(line);
    return m ? { m, value: line.slice(m.index + m[0].length).trim() } : null;
}
