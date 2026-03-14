"""Auto-reconnaissance utilities for initial target profiling."""

from __future__ import annotations

import logging
from typing import Any

import requests
from bs4 import BeautifulSoup

logger = logging.getLogger(__name__)


def auto_recon_http(target_url: str, timeout: int = 10) -> dict[str, Any]:
    """Perform automated HTTP reconnaissance on a target.

    Gathers initial information without aggressive scanning:
    - HTTP response headers
    - HTML title and meta tags
    - Technology fingerprints from headers
    - Form actions and input fields
    - Links and resources
    """
    result: dict[str, Any] = {
        "url": target_url,
        "status_code": None,
        "headers": {},
        "title": "",
        "meta_tags": [],
        "technologies": [],
        "forms": [],
        "links": [],
        "error": None,
    }

    try:
        resp = requests.get(
            target_url,
            timeout=timeout,
            verify=False,
            allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; PenAgents/0.1)"},
        )
        result["status_code"] = resp.status_code
        result["headers"] = dict(resp.headers)

        # Technology detection from headers
        techs = []
        server = resp.headers.get("Server", "")
        if server:
            techs.append(f"Server: {server}")
        powered_by = resp.headers.get("X-Powered-By", "")
        if powered_by:
            techs.append(f"X-Powered-By: {powered_by}")
        if "X-AspNet-Version" in resp.headers:
            techs.append(f"ASP.NET: {resp.headers['X-AspNet-Version']}")
        result["technologies"] = techs

        # Parse HTML
        if "text/html" in resp.headers.get("Content-Type", ""):
            soup = BeautifulSoup(resp.text, "html.parser")

            # Title
            title_tag = soup.find("title")
            if title_tag:
                result["title"] = title_tag.get_text(strip=True)

            # Meta tags
            for meta in soup.find_all("meta"):
                name = meta.get("name", meta.get("property", ""))
                content = meta.get("content", "")
                if name and content:
                    result["meta_tags"].append({"name": name, "content": content[:200]})

            # Forms
            for form in soup.find_all("form"):
                form_info = {
                    "action": form.get("action", ""),
                    "method": form.get("method", "GET").upper(),
                    "inputs": [],
                }
                for inp in form.find_all(["input", "textarea", "select"]):
                    form_info["inputs"].append({
                        "name": inp.get("name", ""),
                        "type": inp.get("type", "text"),
                        "value": inp.get("value", ""),
                    })
                result["forms"].append(form_info)

            # Links (deduplicated, limited)
            links = set()
            for a in soup.find_all("a", href=True):
                href = a["href"]
                if href and not href.startswith(("#", "javascript:", "mailto:")):
                    links.add(href)
            result["links"] = sorted(links)[:50]

    except requests.RequestException as e:
        result["error"] = str(e)
        logger.warning("HTTP recon failed for %s: %s", target_url, e)

    return result


def format_recon_report(recon_data: dict[str, Any]) -> str:
    """Format reconnaissance data into a readable report."""
    lines = [
        f"## HTTP Reconnaissance: {recon_data['url']}",
        "",
        f"**Status Code:** {recon_data['status_code']}",
        f"**Title:** {recon_data['title']}",
        "",
    ]

    if recon_data["technologies"]:
        lines.append("### Technologies Detected")
        for tech in recon_data["technologies"]:
            lines.append(f"- {tech}")
        lines.append("")

    if recon_data["forms"]:
        lines.append(f"### Forms ({len(recon_data['forms'])} found)")
        for i, form in enumerate(recon_data["forms"], 1):
            lines.append(f"- Form #{i}: {form['method']} {form['action']}")
            for inp in form["inputs"]:
                lines.append(f"  - Input: name={inp['name']} type={inp['type']}")
        lines.append("")

    if recon_data["links"]:
        lines.append(f"### Links ({len(recon_data['links'])} found)")
        for link in recon_data["links"][:20]:
            lines.append(f"- {link}")
        lines.append("")

    if recon_data.get("error"):
        lines.append(f"### Error: {recon_data['error']}")

    return "\n".join(lines)
