"""
Skill Loader - On-demand vulnerability knowledge base loader.

Loads SKILL.md files based on keyword matching against scan results,
vulnerability hints, or user queries. Designed to inject relevant
attack knowledge into LLM agent prompts.
"""

from functools import lru_cache
from pathlib import Path
from typing import Optional

SKILLS_DIR = Path(__file__).parent

# Maps skill names to lists of detection keywords.
# If any keyword appears in the input text, the corresponding skill is selected.
SKILL_KEYWORDS: dict[str, list[str]] = {
    "sqli": [
        "sql injection", "sqli", "sql error", "mysql", "postgresql", "mssql",
        "oracle", "sqlite", "union select", "order by", "group by",
        "syntax error", "unclosed quotation", "sqlmap", "blind sql",
        "time-based", "boolean-based", "error-based", "database error",
        "' or 1=1", "having 1=1",
    ],
    "xss": [
        "xss", "cross-site scripting", "cross site scripting",
        "reflected xss", "stored xss", "dom xss", "dom-based",
        "script injection", "html injection", "javascript injection",
        "<script>", "onerror", "onload", "alert(", "document.cookie",
        "innerHTML", "outerHTML",
    ],
    "rce": [
        "rce", "remote code execution", "command injection",
        "os command injection", "code execution", "shell injection",
        "system(", "exec(", "eval(", "os.system", "subprocess",
        "cmd injection", "reverse shell", "bind shell",
        "; ls", "| cat", "& whoami", "`id`",
    ],
    "ssrf": [
        "ssrf", "server-side request forgery", "server side request forgery",
        "internal service", "metadata", "169.254.169.254",
        "cloud metadata", "url parameter", "url=", "redirect",
        "open redirect", "fetch url", "load url", "import url",
    ],
    "ssti": [
        "ssti", "server-side template injection", "template injection",
        "jinja2", "jinja", "twig", "freemarker", "velocity",
        "mako", "smarty", "thymeleaf", "pebble",
        "{{", "${", "#{", "<%= ", "{{7*7}}", "${7*7}",
    ],
    "xxe": [
        "xxe", "xml external entity", "xml injection",
        "xml parser", "xml input", "doctype", "<!entity",
        "system \"file://", "dtd", "xml bomb", "billion laughs",
        "soap", "xml api", "svg upload",
    ],
    "file-upload": [
        "file upload", "upload vulnerability", "unrestricted upload",
        "webshell", "web shell", "shell upload", "image upload",
        "avatar upload", "file extension", "mime type bypass",
        "content-type bypass", "upload bypass", "php shell",
        "asp shell", "jsp shell",
    ],
    "auth-bypass": [
        "auth bypass", "authentication bypass", "login bypass",
        "default credentials", "default password", "broken authentication",
        "session fixation", "session hijacking", "credential stuffing",
        "brute force", "password reset", "otp bypass", "mfa bypass",
        "2fa bypass", "privilege escalation",
    ],
    "idor": [
        "idor", "insecure direct object reference", "direct object reference",
        "bola", "broken object level authorization",
        "parameter tampering", "horizontal privilege",
        "user_id=", "account_id=", "order_id=", "doc_id=",
        "access control", "authorization bypass",
    ],
    "jwt": [
        "jwt", "json web token", "bearer token",
        "jwt none", "jwt alg none", "algorithm confusion",
        "jwt secret", "jwt brute", "jwt crack",
        "jwk", "jku", "kid injection",
        "eyj", "base64url",
    ],
    "api-security": [
        "api security", "api testing", "rest api", "graphql",
        "api endpoint", "api key", "api auth", "api rate limit",
        "swagger", "openapi", "api enumeration",
        "mass assignment", "excessive data exposure",
        "broken function level authorization", "bfla",
        "api abuse", "graphql introspection",
    ],
    "web-recon": [
        "recon", "reconnaissance", "enumeration",
        "directory enumeration", "dir busting", "subdomain",
        "fingerprint", "tech stack", "wappalyzer",
        "gobuster", "dirsearch", "ffuf", "nikto",
        "nmap", "whatweb", "dns enum", "vhost",
        "information gathering", "osint",
    ],
    "deserialization": [
        "deserialization", "deserialisation", "insecure deserialization",
        "object injection", "unserialize", "pickle",
        "java deserialization", "ysoserial", "marshalling",
        "objectinputstream", "readobject", "php object injection",
        ".net deserialization", "viewstate", "binary formatter",
    ],
}


def detect_skills_from_text(text: str) -> list[str]:
    """
    Analyze input text and return a list of relevant skill names.

    Scans the text for keywords associated with each vulnerability type
    and returns all matching skill names, sorted by relevance (number
    of keyword matches, descending).

    Args:
        text: Input text from scan results, vulnerability reports,
              or user queries.

    Returns:
        List of skill names sorted by relevance.
    """
    if not text:
        return []

    text_lower = text.lower()
    scores: dict[str, int] = {}

    for skill_name, keywords in SKILL_KEYWORDS.items():
        match_count = sum(1 for kw in keywords if kw in text_lower)
        if match_count > 0:
            scores[skill_name] = match_count

    # Sort by match count descending
    return sorted(scores, key=lambda s: scores[s], reverse=True)


@lru_cache(maxsize=32)
def load_skill(skill_name: str) -> Optional[str]:
    """
    Load a SKILL.md file for the given skill name.

    Args:
        skill_name: Name of the skill directory (e.g., "sqli", "xss").

    Returns:
        Contents of the SKILL.md file, or None if not found.
    """
    skill_path = SKILLS_DIR / skill_name / "SKILL.md"
    if not skill_path.is_file():
        return None
    return skill_path.read_text(encoding="utf-8")


def load_skills_for_context(
    hint_text: str,
    max_skills: int = 3,
) -> str:
    """
    Detect relevant skills from hint text and return combined knowledge.

    This is the main entry point for injecting skill knowledge into
    agent prompts. It detects which vulnerability types are relevant
    based on the hint text, loads the corresponding SKILL.md files,
    and returns them as a combined string.

    Args:
        hint_text: Text containing vulnerability hints, scan results,
                   or user queries.
        max_skills: Maximum number of skills to load (default 3)
                    to avoid context window bloat.

    Returns:
        Combined skill knowledge as a formatted string, or empty
        string if no skills are relevant.
    """
    detected = detect_skills_from_text(hint_text)
    if not detected:
        return ""

    parts: list[str] = []
    loaded = 0

    for skill_name in detected:
        if loaded >= max_skills:
            break
        content = load_skill(skill_name)
        if content:
            parts.append(
                f"--- Skill Knowledge: {skill_name.upper()} ---\n\n{content}"
            )
            loaded += 1

    if not parts:
        return ""

    remaining = [s for s in detected[loaded:] if (SKILLS_DIR / s / "SKILL.md").is_file()]
    footer = ""
    if remaining:
        footer = (
            f"\n\n--- Additional relevant skills available: "
            f"{', '.join(remaining)} ---"
        )

    return "\n\n".join(parts) + footer


def list_available_skills() -> list[str]:
    """
    Return a list of all available skill names that have SKILL.md files.
    """
    skills = []
    for child in SKILLS_DIR.iterdir():
        if child.is_dir() and (child / "SKILL.md").is_file():
            skills.append(child.name)
    return sorted(skills)
