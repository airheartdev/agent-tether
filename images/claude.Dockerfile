FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --chmod=0555 claude /opt/claude
COPY --chmod=0555 runner /agent-tether-runner
USER 1000:1000
ENTRYPOINT ["/agent-tether-runner"]
