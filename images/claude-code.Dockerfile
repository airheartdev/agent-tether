FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
# Python-only code-mode runtime (JavaScript is deferred). No Node or network clients.
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /scratch \
 && chown 1000:1000 /scratch
COPY --chmod=0555 claude /opt/claude
COPY --chmod=0555 runner /agent-tether-runner
USER 1000:1000
ENTRYPOINT ["/agent-tether-runner"]
