FROM python:3.12-slim

# Outils de scan externes (arsenal). nuclei et ffuf installés via binaires release.
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap nikto hydra sqlmap whatweb dnsutils \
      ca-certificates curl git libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

# nuclei + ffuf (amd64)
RUN set -eux; \
    NUCLEI=3.3.7; FFUF=2.1.0; \
    curl -fsSL -o /tmp/n.zip "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI}/nuclei_${NUCLEI}_linux_amd64.zip" && \
    (cd /tmp && unzip -o n.zip nuclei -d /usr/local/bin || true); \
    curl -fsSL -o /tmp/f.tgz "https://github.com/ffuf/ffuf/releases/download/v${FFUF}/ffuf_${FFUF}_linux_amd64.tar.gz" && \
    tar -xzf /tmp/f.tgz -C /usr/local/bin ffuf || true; \
    chmod +x /usr/local/bin/nuclei /usr/local/bin/ffuf 2>/dev/null || true; \
    rm -f /tmp/n.zip /tmp/f.tgz

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt wapiti3

COPY scanner ./scanner
COPY app ./app
COPY site ./site

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
