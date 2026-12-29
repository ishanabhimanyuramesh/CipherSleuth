# Isolated CipherSleuth runs. Recommended for untrusted challenges:
#   docker build -t ciphersleuth .
#   docker run --rm --network none --read-only --tmpfs /tmp \
#     -v "$PWD/samples/ecdsa-lcg:/challenge:ro" ciphersleuth scan /challenge
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends file \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 sleuth
WORKDIR /app
COPY pyproject.toml ./
COPY ciphersleuth ./ciphersleuth
RUN pip install --no-cache-dir ".[crypto]"
USER sleuth
ENV CIPHERSLEUTH_HOME=/tmp/ciphersleuth
ENTRYPOINT ["ciphersleuth"]
CMD ["--help"]
