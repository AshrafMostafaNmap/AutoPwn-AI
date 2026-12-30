# AutoPwn server image (T2.5, U3.1). Multi-stage with split `runtime` and `worker` targets:
#   1) web:     builds the React 19 dashboard SPA
#   2) tools:   downloads SHA-256 verified Go assessment binaries + pinned nuclei-templates
#   3) runtime: slim Python app image (api, beat, agent, proxy, browser-worker) — no nmap/scanners
#   4) worker:  extends runtime with nmap (ambient CAP_NET_RAW/CAP_NET_ADMIN via setpriv), Go binaries, templates, wordlists
#
# Build context is the repository root (see compose.yaml `build.context: ../..`).

# ---- stage 1: build the dashboard ----
FROM node:22-bookworm-slim AS web
WORKDIR /dashboard
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci
COPY dashboard/ ./
RUN npm run build            # -> /dashboard/dist (index.html + assets)

# ---- stage 2: SHA-256 verified assessment binaries + pinned nuclei-templates ----
FROM debian:bookworm-slim AS tools
ARG DEBIAN_MIRROR=
ARG NUCLEI_VERSION=3.3.9
ARG HTTPX_VERSION=1.6.10
ARG KATANA_VERSION=1.1.2
ARG TLSX_VERSION=1.1.8
ARG SUBFINDER_VERSION=2.6.8
ARG DNSX_VERSION=1.2.1
ARG FFUF_VERSION=2.3.0
ARG GAU_VERSION=2.2.4
ARG NUCLEI_TEMPLATES_VERSION=v10.5.4
# Verified 2026-12-26 against archive/refs/tags/v10.5.4.tar.gz and official release checksums.
ARG NUCLEI_TEMPLATES_SHA256=403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2

RUN if [ -n "${DEBIAN_MIRROR}" ]; then \
      sed -i "s|http://deb.debian.org|${DEBIAN_MIRROR}|g" /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null || true; \
    fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates unzip tar coreutils \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /opt/autopwn/bin /opt/autopwn/nuclei-templates /tmp/dl \
 && arch="$(dpkg --print-architecture)" \
 && case "$arch" in \
      amd64) \
        go_arch=amd64; \
        sha_nuclei=dfecedc31364d70b7291b347c74fd4d1d3185d30301c025b7490717d29daf28a; \
        sha_httpx=e7eb8473530c2d0eb4eb132c7253c0138745d622970f36413c1f349ddd60edb7; \
        sha_katana=710205030c3d07a23d86fe11dac595a3c681ab5fa8daad679c752cbfd4ee0425; \
        sha_tlsx=6826703a2b3d85604883949dcf02981ff50cc85225840d330bdc60f5f0cd4aef; \
        sha_subfinder=d40d13de32260b736afe8863e6ec26066164b2585ccdeaf9f4d2481fef6e7e32; \
        sha_dnsx=7ff88172c1b108d0ccb25a315bcf3f267be4b9d360586b7e9f8799ad89727478; \
        sha_ffuf=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb; \
        sha_gau=10e2e248c37cafb0be3f6d2931125296b95cd4186066d596d47fa417237529a9 ;; \
      arm64) \
        go_arch=arm64; \
        sha_nuclei=f4040212673de766919fe2a9deeb77a307865124701f2f6a4ae8f4dc7b3c18e9; \
        sha_httpx=e1555e7ef5c8d510da1de823c0f9f0313f5518b6db7c9269c06f51e184b85d6b; \
        sha_katana=b8d7e4072db19ea81d25dffbd0d8246b3e9d7ed14cb5de70ee7c1cee8e7fa551; \
        sha_tlsx=d8e6bf8e14db8a7f58ddf7c498cc6a8f964db295f720cf74a7444d77f2b278fc; \
        sha_subfinder=39ab55ae373d3778378e259f296ced94310569e8deb73b52e5cb38420401f76c; \
        sha_dnsx=fb96e9178c1b1e68a589b66398f268fc3836eb2c21fd346d11bb4f81cfa39044; \
        sha_ffuf=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8; \
        sha_gau=c194992df360d3a24e021c6dc5a5a0576cfd769be1d19cccb29adc1d3759637d ;; \
      *) echo "unsupported arch: $arch" >&2; exit 1 ;; \
    esac \
 && dl_zip() { \
      name="$1"; url="$2"; sha="$3"; \
      curl -fsSL --retry 4 --retry-delay 2 -o "/tmp/dl/${name}.zip" "$url"; \
      echo "${sha}  /tmp/dl/${name}.zip" | sha256sum -c -; \
      unzip -o "/tmp/dl/${name}.zip" "$name" -d /opt/autopwn/bin; \
      rm -f "/tmp/dl/${name}.zip"; \
    } \
 && dl_tgz() { \
      name="$1"; url="$2"; sha="$3"; \
      curl -fsSL --retry 4 --retry-delay 2 -o "/tmp/dl/${name}.tgz" "$url"; \
      echo "${sha}  /tmp/dl/${name}.tgz" | sha256sum -c -; \
      tar -xzf "/tmp/dl/${name}.tgz" -C /opt/autopwn/bin "$name"; \
      rm -f "/tmp/dl/${name}.tgz"; \
    } \
 && dl_zip nuclei    "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${go_arch}.zip" "$sha_nuclei" \
 && dl_zip httpx     "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_${go_arch}.zip" "$sha_httpx" \
 && dl_zip katana    "https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VERSION}/katana_${KATANA_VERSION}_linux_${go_arch}.zip" "$sha_katana" \
 && dl_zip tlsx      "https://github.com/projectdiscovery/tlsx/releases/download/v${TLSX_VERSION}/tlsx_${TLSX_VERSION}_linux_${go_arch}.zip" "$sha_tlsx" \
 && dl_zip subfinder "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_${go_arch}.zip" "$sha_subfinder" \
 && dl_zip dnsx      "https://github.com/projectdiscovery/dnsx/releases/download/v${DNSX_VERSION}/dnsx_${DNSX_VERSION}_linux_${go_arch}.zip" "$sha_dnsx" \
 && dl_tgz ffuf      "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${go_arch}.tar.gz" "$sha_ffuf" \
 && dl_tgz gau       "https://github.com/lc/gau/releases/download/v${GAU_VERSION}/gau_${GAU_VERSION}_linux_${go_arch}.tar.gz" "$sha_gau" \
 && chmod +x /opt/autopwn/bin/* \
 && curl -fsSL --retry 4 --retry-delay 2 -o /tmp/dl/nt.tgz \
      "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/${NUCLEI_TEMPLATES_VERSION}.tar.gz" \
 && if [ -n "${NUCLEI_TEMPLATES_SHA256}" ]; then \
      echo "${NUCLEI_TEMPLATES_SHA256}  /tmp/dl/nt.tgz" | sha256sum -c -; \
    fi \
 && tar -xzf /tmp/dl/nt.tgz --strip-components=1 -C /opt/autopwn/nuclei-templates \
 && find /opt/autopwn/nuclei-templates -name '*.yaml' -print -quit | grep -q . \
 && rm -rf /tmp/dl

# ---- stage 3: slim Python runtime (no nmap, no Go scanners) ----
FROM python:3.13-slim-bookworm AS runtime
ARG DEBIAN_MIRROR=

RUN if [ -n "${DEBIAN_MIRROR}" ]; then \
      sed -i "s|http://deb.debian.org|${DEBIAN_MIRROR}|g" /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null || true; \
    fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates libatomic1 \
 && rm -rf /var/lib/apt/lists/*

# Install third-party dependencies in a cached layer before copying application source.
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
RUN mkdir -p autopwn && printf '__version__ = "0.0.0"\n' > autopwn/__init__.py \
 && pip install --no-cache-dir setuptools '.[proxy,browser]' \
 && rm -rf autopwn build *.egg-info
COPY autopwn/ ./autopwn/
RUN pip install --no-cache-dir --no-deps --no-build-isolation .

# The built dashboard, served by the api role from the same origin as /api.
COPY --from=web /dashboard/dist /app/web

# A non-root user owns the writable data directory (secrets, TLS cert, evidence, llm.json).
RUN groupadd --system --gid 10001 autopwn \
 && useradd --system --uid 10001 --gid 10001 --home-dir /data --create-home autopwn \
 && mkdir -p /data/llm /data/vaults /data/evidence /data/tls /data/proxy /app/web \
 && chown -R autopwn:autopwn /data
USER autopwn

ENV AUTOPWN_DATA_DIR=/data \
    AUTOPWN_WEB_DIR=/app/web \
    HOME=/data \
    XDG_CONFIG_HOME=/data/.config \
    PYTHONUNBUFFERED=1

EXPOSE 8443 8444
ENTRYPOINT ["autopwn"]
CMD ["serve"]

# ---- stage 4: worker image with nmap + verified Go assessment binaries ----
FROM runtime AS worker
ARG DEBIAN_MIRROR=
USER root

RUN if [ -n "${DEBIAN_MIRROR}" ]; then \
      sed -i "s|http://deb.debian.org|${DEBIAN_MIRROR}|g" /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null || true; \
    fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends nmap \
 && rm -rf /var/lib/apt/lists/*

COPY --from=tools /opt/autopwn/bin/ /opt/autopwn/bin/
COPY --from=tools /opt/autopwn/nuclei-templates /opt/autopwn/nuclei-templates
COPY deploy/server/wordlists /opt/autopwn/wordlists

RUN mkdir -p /data/.config/nuclei /data/.config/ffuf/scraper \
 && printf '{"nuclei-templates-directory":"/opt/autopwn/nuclei-templates"}\n' > /data/.config/nuclei/.templates-config.json \
 && chown -R autopwn:autopwn /data/.config \
 && chmod -R a+rX /opt/autopwn/nuclei-templates
USER autopwn

ENV PATH="/opt/autopwn/bin:${PATH}" \
    AUTOPWN_NUCLEI_TEMPLATES=/opt/autopwn/nuclei-templates

# Smoke-check all 9 assessment binaries, templates, and wordlists (Go httpx must shadow Python stub).
RUN command -v setpriv >/dev/null 2>&1 \
 && for b in nmap nuclei httpx katana tlsx subfinder dnsx ffuf gau; do \
      command -v "$b" >/dev/null 2>&1 || { echo "missing binary: $b" >&2; exit 1; }; \
    done \
 && /opt/autopwn/bin/httpx -version >/dev/null 2>&1 \
 && test "$(command -v httpx)" = "/opt/autopwn/bin/httpx" \
 && find /opt/autopwn/nuclei-templates -name '*.yaml' -print -quit | grep -q . \
 && test -s /opt/autopwn/wordlists/web-common.txt \
 && test -s /opt/autopwn/wordlists/api-common.txt \
 && test -s /opt/autopwn/wordlists/params-common.txt

CMD ["worker"]
