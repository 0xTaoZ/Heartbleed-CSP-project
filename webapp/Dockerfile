FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

# Render the level briefs / how-to docs as HTML in the portal (read-only).
RUN pip install --no-cache-dir markdown==3.7

WORKDIR /app
COPY server.py /app/server.py

EXPOSE 8080

CMD ["python3", "-u", "/app/server.py"]