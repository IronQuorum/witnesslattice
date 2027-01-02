# syntax=docker/dockerfile:1
ARG PYTHON_IMAGE=python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

FROM ${PYTHON_IMAGE} AS wheels
WORKDIR /build
COPY pyproject.toml README.md LICENSE MANIFEST.in ./
COPY src ./src
RUN python -m pip wheel --no-cache-dir --wheel-dir /wheelhouse '.[identity,mcp,models,github,outcomes,a2a,service]'

FROM ${PYTHON_IMAGE} AS runtime
RUN --mount=type=bind,from=wheels,source=/wheelhouse,target=/wheelhouse,readonly \
    python -m pip install --no-cache-dir --no-index --find-links=/wheelhouse \
    'witnesslattice[identity,mcp,models,github,outcomes,a2a,service]'

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
USER 65532:65532
ENTRYPOINT ["witnesslattice"]
CMD ["--help"]
