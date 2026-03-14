# Web Reconnaissance Knowledge Base

## Overview

Web reconnaissance is the initial phase of penetration testing where information about the target is gathered systematically. It involves discovering subdomains, directories, technologies, open ports, and potential attack surfaces. Thorough recon significantly increases the chances of finding vulnerabilities.

- **OWASP Classification**: Supports identification of all OWASP Top 10 categories
- **Common Targets**: Web applications, APIs, cloud infrastructure, DNS, email systems
- **Severity**: Informational (but enables finding critical vulnerabilities)
- **Phases**: Passive recon (OSINT) and Active recon (direct interaction)

## Detection Methods

### This section covers what to detect during reconnaissance

1. **Subdomains and virtual hosts** - Expand attack surface
2. **Directory and file structure** - Find hidden/admin pages
3. **Technology stack** - Identify frameworks, versions for known CVEs
4. **Open ports and services** - Map network attack surface
5. **Information leakage** - Credentials, API keys, internal paths

## Exploitation Techniques

### Subdomain Discovery

```bash
# Subfinder - passive subdomain enumeration
subfinder -d target.com -silent -o subdomains.txt

# Amass - comprehensive subdomain enumeration
amass enum -d target.com -passive -o subdomains.txt

# Amass - active mode
amass enum -d target.com -active -brute -o subdomains.txt

# Assetfinder
assetfinder --subs-only target.com

# DNSx - resolve discovered subdomains
cat subdomains.txt | dnsx -silent -a -resp

# Httpx - check which subdomains have live HTTP services
cat subdomains.txt | httpx -silent -status-code -title -tech-detect

# Brute force subdomains
ffuf -u "http://FUZZ.target.com" -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -mc 200,301,302,401,403

# DNSRecon
dnsrecon -d target.com -t brt -D /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt

# Certificate transparency logs
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | sort -u

# Google dorking for subdomains
site:*.target.com -www
```

### Directory and File Enumeration

```bash
# Gobuster - directory brute force
gobuster dir -u http://target.com -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt -t 50 -o dirs.txt

# Gobuster - with extensions
gobuster dir -u http://target.com -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt -x php,asp,aspx,jsp,html,txt,bak -t 50

# Dirsearch
dirsearch -u http://target.com -e php,asp,aspx,jsp,html -t 50

# ffuf - flexible fuzzer
ffuf -u http://target.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt -mc 200,204,301,302,307,401,403 -t 50

# ffuf - with recursion
ffuf -u http://target.com/FUZZ -w /usr/share/wordlists/dirb/common.txt -recursion -recursion-depth 2

# feroxbuster - recursive content discovery
feroxbuster -u http://target.com -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt -t 50

# Common sensitive files to check
/robots.txt
/sitemap.xml
/.git/HEAD
/.git/config
/.env
/.env.bak
/web.config
/crossdomain.xml
/.htaccess
/server-status
/server-info
/.svn/entries
/.DS_Store
/WEB-INF/web.xml
/backup.zip
/backup.sql
/database.sql
/phpinfo.php
/info.php
/test.php
/admin/
/administrator/
/wp-admin/
/wp-login.php
/api/swagger.json
```

### Virtual Host Discovery

```bash
# ffuf - vhost discovery
ffuf -u http://target.com -H "Host: FUZZ.target.com" -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -fs SIZE_OF_DEFAULT_RESPONSE

# Gobuster vhost mode
gobuster vhost -u http://target.com -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt

# Manual test with curl
curl -s -H "Host: admin.target.com" http://TARGET_IP/ | head -20
```

### Technology Fingerprinting

```bash
# Wappalyzer (browser extension or CLI)
# Identifies frameworks, CMS, programming languages, web servers

# WhatWeb - web technology identification
whatweb http://target.com -v

# Builtwith (online)
# https://builtwith.com/target.com

# httpx with tech detection
echo "http://target.com" | httpx -tech-detect -status-code -title

# Check HTTP headers for tech clues
curl -sI http://target.com

# Key headers to examine:
# Server: Apache/2.4.41, nginx/1.18.0, IIS/10.0
# X-Powered-By: PHP/7.4.3, Express, ASP.NET
# X-AspNet-Version: 4.0.30319
# X-Generator: WordPress 5.8
# Set-Cookie: PHPSESSID (PHP), JSESSIONID (Java), ASP.NET_SessionId (.NET)

# Nikto - web server scanner
nikto -h http://target.com -o nikto_results.txt

# Nmap - service version detection
nmap -sV -sC -p80,443,8080,8443 target.com

# Check for WordPress
curl -s http://target.com/wp-login.php | head -5
wpscan --url http://target.com --enumerate u,vp,vt

# Check for common CMS
/wp-admin/               # WordPress
/administrator/          # Joomla
/user/login              # Drupal
/admin/                  # Various
/typo3/                  # TYPO3
```

### Port Scanning and Service Discovery

```bash
# Nmap - standard scan
nmap -sV -sC -p- target.com -oN nmap_full.txt

# Nmap - quick top ports
nmap -sV --top-ports 1000 target.com

# Nmap - UDP scan
nmap -sU --top-ports 100 target.com

# Nmap - script scan for vulnerabilities
nmap --script vuln -p80,443 target.com

# Masscan - fast port scanning
masscan -p1-65535 TARGET_IP --rate=1000

# Rustscan - fast port scanner
rustscan -a target.com -- -sV -sC
```

### JavaScript and Source Code Analysis

```bash
# Extract endpoints from JavaScript files
# LinkFinder
python3 linkfinder.py -i http://target.com -d -o cli

# Extract API keys and secrets from JS
# SecretFinder
python3 SecretFinder.py -i http://target.com/app.js -o cli

# Grep for sensitive patterns in JS
curl -s http://target.com/app.js | grep -oiE "(api[_-]?key|api[_-]?secret|password|token|auth|secret|key)['\"]?\s*[:=]\s*['\"][^'\"]+['\"]"

# Download and analyze JavaScript
wget -r -l 1 -A js http://target.com -P js_files/
grep -r "api" js_files/ --include="*.js" | head -50

# Source map files (may expose original source code)
curl -s http://target.com/app.js.map | jq .
# Look for .map files appended to JS filenames
```

### Google Dorking / OSINT

```
# Find login pages
site:target.com inurl:login OR inurl:signin OR inurl:admin

# Find exposed files
site:target.com filetype:pdf OR filetype:doc OR filetype:xls OR filetype:sql OR filetype:bak

# Find exposed configuration
site:target.com filetype:env OR filetype:xml OR filetype:conf OR filetype:cfg

# Find error pages (information disclosure)
site:target.com "error" OR "warning" OR "syntax error" OR "stack trace"

# Find exposed directories
site:target.com intitle:"index of"

# Find subdomains via Google
site:*.target.com -www

# GitHub recon
site:github.com "target.com" password OR secret OR api_key
site:github.com "target.com" filename:env OR filename:config

# Shodan searches
hostname:target.com
org:"Target Company Name"
ssl.cert.subject.cn:target.com
```

### Cloud and Infrastructure Recon

```bash
# AWS S3 bucket discovery
# Common naming patterns:
# target-com, target.com, target-backup, target-assets, target-data
aws s3 ls s3://target-com --no-sign-request 2>/dev/null
aws s3 ls s3://target-backup --no-sign-request 2>/dev/null

# S3 bucket brute force
python3 cloud_enum.py -k target -k target.com

# Azure blob storage
curl -s "https://target.blob.core.windows.net/\$web?restype=container&comp=list"

# GCP storage
curl -s "https://storage.googleapis.com/target-com"

# Check for exposed cloud metadata (if you have SSRF)
curl http://169.254.169.254/latest/meta-data/
```

### Email and User Enumeration

```bash
# theHarvester - email and subdomain harvesting
theHarvester -d target.com -b all

# Hunter.io (API)
curl "https://api.hunter.io/v2/domain-search?domain=target.com&api_key=API_KEY"

# Verify email addresses
# smtp-user-enum
smtp-user-enum -M VRFY -U users.txt -t mail.target.com

# LinkedIn employee enumeration (manual)
# Search LinkedIn for target company employees
# Build username patterns: john.doe, jdoe, j.doe, etc.
```

### Web Application Firewall (WAF) Detection

```bash
# wafw00f - WAF detection
wafw00f http://target.com

# Nmap WAF detection
nmap --script http-waf-detect -p80,443 target.com
nmap --script http-waf-fingerprint -p80,443 target.com

# Manual WAF detection
# Send common attack payloads and observe response
curl "http://target.com/?id=1' OR 1=1--" -v
# Look for WAF-specific error pages, headers, or cookies
# Common WAF indicators:
# Cloudflare: cf-ray header
# AWS WAF: x-amzn-RequestId
# Akamai: AkamaiGHost
# ModSecurity: Mod_Security response
```

## Verification Methods

1. **Validate findings**: Confirm discovered subdomains resolve and are in scope
2. **Verify technologies**: Cross-reference multiple fingerprinting tools
3. **Confirm access**: Verify discovered pages/files are accessible
4. **Evidence collection**:
   - Subdomain list with IP addresses
   - Directory listing results
   - Technology stack summary
   - Port scan results
   - Screenshots of discovered pages (gowitness, aquatone)

## Remediation Suggestions

### Quick Mitigations
- Remove sensitive files from web root (backups, .env, .git)
- Configure proper robots.txt (but do not rely on it for security)
- Disable directory listing
- Remove version information from HTTP headers
- Restrict access to admin panels by IP

### Root Cause Fixes
- Implement proper access controls on all directories and files
- Use security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options)
- Regularly audit exposed assets and subdomains
- Implement DNS monitoring for unauthorized subdomain takeover
- Use centralized secrets management (no secrets in source code)
- Remove unused subdomains and services
- Conduct regular attack surface assessments
- Implement network segmentation between public and internal services
