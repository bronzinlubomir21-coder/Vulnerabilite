FROM python:3.12-slim

# Essentiels (doivent reussir)
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git unzip \
    && rm -rf /var/lib/apt/lists/*

# Outils de scan externes (OPTIONNELS : ne doivent jamais casser le build).
# Si un paquet manque ou echoue, l'app web demarre quand meme ; le moteur
# saute proprement les outils absents.
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap hydra sqlmap whatweb dnsutils perl libnet-ssleay-perl \
    || echo "[warn] certains outils externes non installes (optionnel)" ; \
    rm -rf /var/lib/apt/lists/* || true

# nikto n'existe plus dans Debian trixie -> installe via son depot (OPTIONNEL)
RUN (git clone --depth 1 https://github.com/sullo/nikto /opt/nikto \
       && ln -sf /opt/nikto/program/nikto.pl /usr/local/bin/nikto \
       && chmod +x /opt/nikto/program/nikto.pl) \
    || echo "[warn] nikto non installe (optionnel)"

# nuclei + ffuf (amd64) — OPTIONNELS
RUN NUCLEI=3.3.7; FFUF=2.1.0; \
    (curl -fsSL -o /tmp/n.zip "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI}/nuclei_${NUCLEI}_linux_amd64.zip" \
       && cd /tmp && unzip -o n.zip nuclei -d /usr/local/bin) || echo "[warn] nuclei non installe"; \
    (curl -fsSL -o /tmp/f.tgz "https://github.com/ffuf/ffuf/releases/download/v${FFUF}/ffuf_${FFUF}_linux_amd64.tar.gz" \
       && tar -xzf /tmp/f.tgz -C /usr/local/bin ffuf) || echo "[warn] ffuf non installe"; \
    chmod +x /usr/local/bin/nuclei /usr/local/bin/ffuf 2>/dev/null || true; \
    rm -f /tmp/n.zip /tmp/f.tgz || true

WORKDIR /srv
COPY requirements.txt .
# Dependances COEUR de l'app (doivent reussir ; toutes disponibles en wheels)
RUN pip install --no-cache-dir -r requirements.txt
# wapiti3 : scanner externe OPTIONNEL, ne doit pas casser le build
RUN pip install --no-cache-dir wapiti3 || echo "[warn] wapiti3 non installe (optionnel)"

COPY scanner ./scanner
COPY app ./app
COPY site ./site

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
