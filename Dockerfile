# pqc-readiness-check as a container: no Node.js install needed on the host.
#   docker run --rm ghcr.io/genieincodebottle/pqc-readiness-check hosts example.com
#   docker run --rm -v "$PWD:/scan" ghcr.io/genieincodebottle/pqc-readiness-check code . --html
# Cloud checks (aws, azure, gcp, k8s) need those CLIs, which this image does not include.

# node:24-alpine, pinned by digest (Dependabot keeps it current).
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f

LABEL org.opencontainers.image.title="pqc-readiness-check" \
      org.opencontainers.image.description="Find RSA and elliptic-curve cryptography, rate post-quantum risk, get a mitigation plan. Read-only." \
      org.opencontainers.image.source="https://github.com/genieincodebottle/pqc-readiness-check" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY package.json LICENSE README.md ./
COPY bin ./bin
COPY src ./src

# Host checks need OpenSSL 3.5 or later to offer ML-KEM. Fail the build, not the user's scan.
RUN node -e "const [a,b]=process.versions.openssl.split('.').map(Number); if (a<3||(a===3&&b<5)) { console.error('OpenSSL '+process.versions.openssl+' is older than 3.5'); process.exit(1) }" \
 && node /app/bin/pqc-check.js --version \
 && mkdir -p /scan && chown node:node /scan

# No dependencies to install. Run as the unprivileged "node" user; mount your files at /scan.
# /scan is owned by that user, so a run without a mounted folder can still write its report.
USER node
WORKDIR /scan
ENTRYPOINT ["node", "/app/bin/pqc-check.js"]
CMD ["--help"]
