# Roadmap

What comes next, roughly in order. Comment on the linked issue or open one if you need something sooner.

## Verify with real accounts

- **Azure, GCP and Kubernetes scanners** are tested against recorded CLI output. Reports from real tenants, especially of false positives or missed resources, move them out of "experimental".

## More coverage

- **Certificate Manager (GCP)** and **Azure Front Door classic**.
- **Kubernetes Gateway API** TLS settings and **Istio** mesh TLS.
- **Java keystores and PKCS#12 files**: list the key types inside.
- **More dependency ecosystems**: NuGet (.NET) and Swift Package Manager.
- **Traefik and Caddy** configuration.
- **IPsec on cloud VPN gateways** (AWS Site-to-Site, Azure VPN Gateway, GCP Cloud VPN) through the read-only CLIs.

## Better results

- **Post-quantum signatures**: report ML-DSA certificates and SSH host keys as they appear in the wild.
- **Trend reports**: compare two runs over time, beyond the pass/fail baseline.
- **Policy file**: let teams raise or lower a rule's severity without editing the code.

## Not planned

- Anything that changes the systems it scans.
- Sending results to a hosted service. Reports stay on your machine.
