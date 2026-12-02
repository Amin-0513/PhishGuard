# PhishGuard AI - one image used by both the dashboard and the inbox-monitor services.
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1 \
    TZ=Asia/Karachi

WORKDIR /app

# Dependencies first (cached layer). CPU-only PyTorch keeps the image small.
COPY requirements-docker.txt .
RUN pip install --extra-index-url https://download.pytorch.org/whl/cpu -r requirements-docker.txt

# App code + config + trained models.
COPY phishguard/ phishguard/
COPY pages/ pages/
COPY models/ models/
COPY .streamlit/ .streamlit/
COPY app.py config.yaml ./

# Run as a non-root user; data/ and reports/ are mounted as volumes.
RUN useradd --create-home --uid 1000 phishguard \
    && mkdir -p data reports \
    && chown -R phishguard:phishguard /app
USER phishguard

EXPOSE 8501
CMD ["streamlit", "run", "app.py", "--server.port=8501", "--server.address=0.0.0.0", "--server.headless=true"]
