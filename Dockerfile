# Bastion — a minimal, offline Kubernetes RBAC/pod-security attack-path analyzer.
#
# The image runs the exact same `bastion` CLI as a local install. It needs no
# network at runtime (Bastion never calls an API server), so it is built to run
# as a non-root user with a read-only filesystem and no added capabilities.
#
#   docker build -t bastion:local .
#   docker run --rm -v "$PWD/manifests:/work:ro" bastion:local scan /work --format sarif --stdout
#
# Mount your manifests read-only at /work and pass any `bastion` command.

# ---- build stage: produce a wheel so the runtime image carries no build tools -
FROM python:3.12-slim AS build
WORKDIR /src
COPY . .
RUN pip install --no-cache-dir build \
 && python -m build --wheel --outdir /dist

# ---- runtime stage: just Python + the wheel + its one dependency --------------
FROM python:3.12-slim AS runtime

# A non-root user. Bastion only ever reads files, so it never needs privilege.
RUN useradd --create-home --uid 10001 bastion
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm -f /tmp/*.whl

USER bastion
WORKDIR /work

# `bastion` is the console entry point declared in pyproject.toml.
ENTRYPOINT ["bastion"]
CMD ["--help"]
