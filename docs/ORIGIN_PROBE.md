# Measuring the CDN to origin hop

A CDN can offer post-quantum key exchange to browsers and still use classical key exchange when it connects to your origin server. You cannot see that hop from outside, because a well-configured origin only accepts connections from the CDN.

This probe records what the CDN offers your origin. It runs on the origin server, adds one new file, and you remove it afterwards.

## How it works

nginx's `$ssl_curves` variable lists every key-exchange group a client offers, including groups nginx itself cannot use. Unknown groups are shown in hex. **X25519MLKEM768 appears as `0x11ec`.** If your CDN's connections never include `0x11ec`, the CDN does not offer ML-KEM to origins, and upgrading the origin's OpenSSL will not change that hop.

Needs nginx 1.11 or later for `$ssl_curves`. Do **not** add `$ssl_curve` (the picked group): it only exists from nginx 1.21.5, and older versions fail `nginx -t`.

## Steps

Paste one command at a time. Over remote shells such as SSM, a pasted block can interleave.

```bash
# 1. Make sure your TLS server block has no access_log of its own, so an http-level log applies to it
grep -rn access_log /etc/nginx/

# 2. Add a temporary log (new file only, no client IPs)
echo "log_format tlsprobe '\$time_iso8601 \$ssl_protocol offered=\$ssl_curves'; access_log /var/log/nginx/tls-probe.log tlsprobe if=\$ssl_protocol;" | sudo tee /etc/nginx/conf.d/tls-probe.conf

# 3. Validate, then zero-downtime reload. If nginx -t fails, nothing reloads.
sudo nginx -t && sudo systemctl reload nginx

# 4. After a minute of live traffic
sudo tail -n 5 /var/log/nginx/tls-probe.log
sudo grep -c -iE "0x11ec|mlkem" /var/log/nginx/tls-probe.log

# 5. Roll back (always)
sudo rm /etc/nginx/conf.d/tls-probe.conf && sudo nginx -t && sudo systemctl reload nginx && sudo rm -f /var/log/nginx/tls-probe.log
```

If step 1 shows an `access_log` inside your TLS server block, add the `access_log` line from step 2 inside that block instead.

## Reading the result

| `offered=` contains `0x11ec`? | Meaning | What to do |
|---|---|---|
| Yes | The CDN offers ML-KEM; only your origin is missing it | Run nginx linked to OpenSSL 3.5 or later. nginx then uses the hybrid by default |
| No | The CDN offers only classical groups to origins | No origin change helps. Keep the hop off the public internet (for example CloudFront VPC origins), and re-run this probe when your CDN announces origin-side support |

One observation, 2026-12-03: CloudFront offered `prime256v1:X25519:secp384r1` to a custom origin, with no `0x11ec`. Measure your own setup; CDN behaviour changes.

## Checking the origin from the server itself

To confirm whether the origin can accept the hybrid at all, run this on the server (Node 22+ with OpenSSL 3.5, even if the system OpenSSL is older):

```bash
node -e "const t=require('tls');const s=t.connect({host:'127.0.0.1',port:443,servername:'YOUR.HOST.NAME',ecdhCurve:'X25519MLKEM768',rejectUnauthorized:false},()=>{console.log('ACCEPTS X25519MLKEM768',s.getProtocol());s.end()});s.on('error',e=>console.log('REJECTS X25519MLKEM768:',e.code||e.message))"
```
