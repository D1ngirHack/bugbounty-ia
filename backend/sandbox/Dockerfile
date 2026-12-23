# Imagen de herramientas para el sandbox Docker de BugBounty AI.
# Construir desde la raíz del repositorio:
#   docker build -t bugbounty-ai-tools backend/sandbox
# o desde la propia interfaz (Ajustes > Sandbox > Construir imagen).
#
# El contenedor se lanza efímero (--rm), sin privilegios (--cap-drop ALL,
# no-new-privileges), con raíz de solo lectura, /tmp temporal y solo el
# directorio de trabajo de la tarea montado en /work.
FROM kalilinux/kali-rolling

ARG DEBIAN_FRONTEND=noninteractive
ENV HOME=/tmp \
    GOPATH=/opt/go \
    PATH=/opt/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    NUCLEI_TEMPLATES=/opt/nuclei-templates

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl wget git jq \
        dnsutils whois netcat-openbsd \
        python3 python3-pip \
        golang-go \
        nmap nikto whatweb wafw00f \
        ffuf gobuster sqlmap seclists \
    && rm -rf /var/lib/apt/lists/*

# Herramientas de ProjectDiscovery y utilidades Go (mismas rutas en PATH para el contenedor).
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    && go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest \
    && go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
    && go install -v github.com/projectdiscovery/katana/cmd/katana@latest \
    && go install -v github.com/lc/gau/v2/cmd/gau@latest \
    && go install -v github.com/tomnomnom/waybackurls@latest \
    && go install -v github.com/tomnomnom/assetfinder@latest \
    && go install -v github.com/hahwul/dalfox/v2@latest \
    && rm -rf /root/go/pkg /root/.cache/go-build

# Plantillas oficiales de nuclei y SecLists en rutas de solo lectura.
RUN git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git /opt/nuclei-templates \
    && rm -rf /opt/nuclei-templates/.git \
    && git clone --depth 1 https://github.com/danielmiessler/SecLists.git /opt/seclists \
    && rm -rf /opt/seclists/.git

COPY entrypoint.sh /usr/local/bin/bb-entrypoint
RUN chmod 0755 /usr/local/bin/bb-entrypoint

# Usuario sin privilegios; en ejecución se sobrescribe con --user uid:gid del anfitrión.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin scanner
USER 10001
WORKDIR /work

ENTRYPOINT ["/usr/local/bin/bb-entrypoint"]
