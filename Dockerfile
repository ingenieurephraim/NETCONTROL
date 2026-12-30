FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 NETCONTROL_DATA_DIR=/var/lib/netcontrol
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd --system --uid 10001 netcontrol && mkdir -p /var/lib/netcontrol && chown -R netcontrol:netcontrol /var/lib/netcontrol /app
USER netcontrol
EXPOSE 10000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:10000/health/ready', timeout=3)"]
CMD ["sh", "-c", "uvicorn netcontrol_host.main:app --host 0.0.0.0 --port ${PORT:-10000}"]
