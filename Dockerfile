# Reproducible image for Secure IOC Agent tests, seed, approval, MCP servers and agent.
# The language model is not included: the compose "agent" service runs run_agent here and reaches Qwen on the host through the qwen-forwarder container.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --create-home --uid 10001 app \
    && mkdir /data \
    && chown app:app /data

WORKDIR /app

COPY --chown=app:app pyproject.toml ./
COPY --chown=app:app src ./src
COPY --chown=app:app tests ./tests

# I file copiati da Windows arrivano con il bit di esecuzione: lo si rimuove
# (le directory restano attraversabili) per avere permessi Linux corretti.
# pip e setuptools dell'immagine base hanno vulnerabilità note (pip-audit):
# vengono aggiornati prima di installare il progetto.
RUN chmod -R a-x,a+X /app \
    && pip install --upgrade "pip>=26.2" "setuptools>=84.1.0" \
    && pip install -e ".[dev]" \
    && chown -R app:app /app

USER app

VOLUME ["/data"]

CMD ["python", "-m", "pytest", "-q"]
