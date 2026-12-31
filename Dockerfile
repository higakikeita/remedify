# remedify — vendor-neutral remediation decisions, zero dependencies.
# The image is just Python + the single-file tool and its offline snapshots
# (eol_data.json / kev_data.json are read from next to remedify.py).
#
#   docker run --rm -v "$PWD:/work" ghcr.io/higakikeita/remedify:latest scan.json
#   docker run --rm -v "$PWD:/work" ghcr.io/higakikeita/remedify:latest \
#       scan.json --format shell > fix.sh
FROM python:3.12-slim

# Non-root; /work is where users mount their scan files.
RUN useradd --create-home --uid 10001 remedify \
    && mkdir -p /app /work \
    && chown remedify:remedify /work

COPY remedify.py remedify_mcp.py eol_data.json kev_data.json LICENSE /app/

USER remedify
WORKDIR /work
ENTRYPOINT ["python3", "/app/remedify.py"]
CMD ["--help"]
