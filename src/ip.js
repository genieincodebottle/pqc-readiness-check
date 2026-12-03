// IP address helpers for the SSRF guard and DNS reply matching. They work on the parsed
// numeric address, so every spelling of the same address ("::ffff:7f00:1", "::ffff:127.0.0.1",
// "0:0:0:0:0:ffff:7f00:0001", "2001:0db8::1") is treated alike.
import net from 'node:net';

/** "1.2.3.4" -> [1,2,3,4], or null. */
function v4(s) {
    if (!net.isIPv4(s)) return null;
    return s.split('.').map(Number);
}

/** IPv6 text (zone and brackets allowed) -> 8 numbers, or null. */
export function parseIPv6(input) {
    let s = String(input ?? '').trim().replace(/^\[|\]$/g, '');
    const zone = s.indexOf('%');
    if (zone >= 0) s = s.slice(0, zone);
    if (!net.isIPv6(s)) return null;
    // An embedded dotted IPv4 tail becomes two groups.
    const tail = s.lastIndexOf(':');
    const last = s.slice(tail + 1);
    if (last.includes('.')) {
        const q = v4(last);
        if (!q) return null;
        s = `${s.slice(0, tail + 1)}${((q[0] << 8) | q[1]).toString(16)}:${((q[2] << 8) | q[3]).toString(16)}`;
    }
    const [head, rest] = s.includes('::') ? s.split('::') : [s, null];
    const h = head ? head.split(':') : [];
    const r = rest === null ? [] : rest ? rest.split(':') : [];
    const fill = rest === null ? 0 : 8 - h.length - r.length;
    const groups = [...h, ...new Array(Math.max(0, fill)).fill('0'), ...r].map((g) => parseInt(g, 16));
    return groups.length === 8 && groups.every((g) => g >= 0 && g <= 0xffff) ? groups : null;
}

const v4FromGroups = (a, b) => [a >> 8, a & 255, b >> 8, b & 255];

/** Canonical text for comparing addresses: IPv4 dotted, IPv6 as 8 lowercase groups; IPv4-mapped -> IPv4. */
export function canonicalIp(input) {
    const s = String(input ?? '').trim().replace(/^\[|\]$/g, '');
    if (net.isIPv4(s)) return s;
    const g = parseIPv6(s);
    if (!g) return null;
    if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return v4FromGroups(g[6], g[7]).join('.');
    return g.map((x) => x.toString(16)).join(':');
}

function internalV4([a, b, c]) {
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254)
        || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 0 && c === 0) || (a === 192 && b === 168)
        || (a === 198 && (b === 18 || b === 19)) || a >= 224; // 224/4 multicast, 240/4 reserved, broadcast
}

/**
 * True for addresses that must not be reached from a URL found in a remote document: loopback,
 * private, link-local, CGNAT, benchmark, multicast and reserved, including IPv4 hidden inside
 * IPv6 (mapped, compatible, NAT64 64:ff9b::/96 and 6to4 2002::/16).
 */
export function isInternalIp(input) {
    const s = String(input ?? '').trim().replace(/^\[|\]$/g, '');
    const q = v4(s);
    if (q) return internalV4(q);
    const g = parseIPv6(s);
    if (!g) return false;
    if (g.every((x) => x === 0) || (g.slice(0, 7).every((x) => x === 0) && g[7] === 1)) return true; // :: and ::1
    if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0)) return internalV4(v4FromGroups(g[6], g[7])); // mapped / compatible
    if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return internalV4(v4FromGroups(g[6], g[7])); // NAT64
    if (g[0] === 0x2002) return internalV4(v4FromGroups(g[1], g[2])); // 6to4
    return (g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0 || (g[0] & 0xff00) === 0xff00;
}
