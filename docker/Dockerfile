FROM kalilinux/kali-rolling

# Avoid interactive prompts during build
ENV DEBIAN_FRONTEND=noninteractive

# Update and install essential penetration testing tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Core tools
    python3 python3-pip python3-venv \
    curl wget git \
    # Network scanning
    nmap \
    # Web scanning
    nikto dirb gobuster \
    # SQL injection
    sqlmap \
    # Web analysis
    whatweb wafw00f \
    # Exploitation
    commix \
    # Wordlists
    wordlists \
    # Utilities
    net-tools iputils-ping dnsutils \
    jq bc \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Install Python tools
RUN pip3 install --break-system-packages --no-cache-dir \
    requests \
    beautifulsoup4 \
    lxml \
    pycryptodome \
    PyJWT \
    httpx

# Install additional tools that may not be in apt
# nuclei - fast vulnerability scanner
RUN curl -sL https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_$(curl -s https://api.github.com/repos/projectdiscovery/nuclei/releases/latest | grep -oP '"tag_name":\s*"v\K[^"]+')_linux_amd64.zip -o /tmp/nuclei.zip \
    && unzip -o /tmp/nuclei.zip -d /usr/local/bin/ nuclei \
    && chmod +x /usr/local/bin/nuclei \
    && rm /tmp/nuclei.zip \
    || echo "nuclei installation skipped"

# httpx - fast HTTP toolkit
RUN curl -sL https://github.com/projectdiscovery/httpx/releases/latest/download/httpx_$(curl -s https://api.github.com/repos/projectdiscovery/httpx/releases/latest | grep -oP '"tag_name":\s*"v\K[^"]+')_linux_amd64.zip -o /tmp/httpx.zip \
    && unzip -o /tmp/httpx.zip -d /usr/local/bin/ httpx \
    && chmod +x /usr/local/bin/httpx \
    && rm /tmp/httpx.zip \
    || echo "httpx installation skipped"

# subfinder - subdomain discovery
RUN curl -sL https://github.com/projectdiscovery/subfinder/releases/latest/download/subfinder_$(curl -s https://api.github.com/repos/projectdiscovery/subfinder/releases/latest | grep -oP '"tag_name":\s*"v\K[^"]+')_linux_amd64.zip -o /tmp/subfinder.zip \
    && unzip -o /tmp/subfinder.zip -d /usr/local/bin/ subfinder \
    && chmod +x /usr/local/bin/subfinder \
    && rm /tmp/subfinder.zip \
    || echo "subfinder installation skipped"

# Set working directory
WORKDIR /workspace

# Default command: keep container running
CMD ["tail", "-f", "/dev/null"]
