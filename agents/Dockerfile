FROM python:3.12-slim
WORKDIR /app
COPY agents/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && groupadd -g 10002 agents && useradd -u 10002 -g 10002 --no-create-home agents && mkdir /data && chown agents:agents /data && chmod 700 /data
COPY agents/*.py agents/catalog.json agents/console.html agents/console.js agents/console.css ./
USER 10002:10002
ENV AGENT_DATA=/data PYTHONUNBUFFERED=1
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=3)"
CMD ["uvicorn","main:app","--host","0.0.0.0","--port","8080","--workers","1","--no-access-log"]
