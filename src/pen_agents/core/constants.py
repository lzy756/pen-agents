"""Global constants for PenAgents framework."""

from enum import StrEnum


class Phase(StrEnum):
    """Penetration test phases following PTES methodology."""

    PRE_ENGAGEMENT = "PRE_ENGAGEMENT"
    RECON = "RECON"
    SCANNING = "SCANNING"
    EXPLOITATION = "EXPLOITATION"
    POST_EXPLOITATION = "POST_EXPLOITATION"
    REPORTING = "REPORTING"


class AgentRole(StrEnum):
    """Agent role identifiers."""

    COMMANDER = "commander"
    ADVISOR = "advisor"
    RECON = "recon"
    SCANNER = "scanner"
    EXPLOIT = "exploit"
    VALIDATOR = "validator"
    REPORTER = "reporter"


class Priority(StrEnum):
    """Task priority levels."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Severity(StrEnum):
    """Vulnerability severity levels (aligned with CVSS)."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# --- Phase Transition Rules ---
PHASE_ORDER = [
    Phase.PRE_ENGAGEMENT,
    Phase.RECON,
    Phase.SCANNING,
    Phase.EXPLOITATION,
    Phase.POST_EXPLOITATION,
    Phase.REPORTING,
]

PHASE_TRANSITIONS = {
    Phase.PRE_ENGAGEMENT: [Phase.RECON],
    Phase.RECON: [Phase.SCANNING],
    Phase.SCANNING: [Phase.EXPLOITATION, Phase.REPORTING],
    Phase.EXPLOITATION: [Phase.POST_EXPLOITATION, Phase.REPORTING],
    Phase.POST_EXPLOITATION: [Phase.REPORTING],
    Phase.REPORTING: [],
}

# --- Agent Behavior ---
MAX_RECENT_TOOL_MESSAGES = 15
COMMANDER_RECENT_MESSAGES = 50
COMMANDER_RECENT_MESSAGES_MAX_CHARS = 120_000
COMMANDER_RECENT_ACTIONS = 100
COMMANDER_RECENT_FINDINGS = 50
COMMANDER_MEMORY_MAX_CHARS = 80_000
COMMANDER_STRUCTURED_CONTEXT_MAX_CHARS = 180_000
COMMANDER_RECON_CONTEXT_MAX_CHARS = 50_000
COMMANDER_SCAN_CONTEXT_MAX_CHARS = 70_000
COMMANDER_FINDINGS_CONTEXT_MAX_CHARS = 50_000
COMMANDER_ADVISOR_CONTEXT_MAX_CHARS = 30_000
COMMANDER_MEMORY_UPDATE_START = "[COMMANDER_MEMORY_UPDATE]"
COMMANDER_MEMORY_UPDATE_END = "[/COMMANDER_MEMORY_UPDATE]"
CONSECUTIVE_FAILURE_THRESHOLD = 3
ADVISOR_CONSULTATION_INTERVAL = 5
MAX_TOTAL_ITERATIONS = 100
TOOL_OUTPUT_MAX_LENGTH = 8000

# --- Execution ---
DEFAULT_COMMAND_TIMEOUT = 120
DEFAULT_POC_TIMEOUT = 120
MAX_COMMAND_TIMEOUT = 600

# --- Dangerous command patterns (blocked) ---
BLOCKED_COMMAND_PATTERNS = [
    r"\brm\s+-rf\s+/",
    r"\bmkfs\b",
    r"\bshutdown\b",
    r"\breboot\b",
    r"\bdd\s+if=",
    r"\b:(){ :\|:& };:",  # fork bomb
    r"\bformat\b.*\b[A-Z]:",
    r"\bfdisk\b",
    r"\bparted\b",
    r"\biptables\s+-F\b",
    r"\bufw\s+disable\b",
]

# --- Task Dispatch Markers ---
DISPATCH_TASK_START = "[DISPATCH_TASK]"
DISPATCH_TASK_END = "[/DISPATCH_TASK]"
REQUEST_ADVISOR_HELP = "[REQUEST_ADVISOR_HELP]"
SUBMIT_FINDING_MARKER = "[SUBMIT_FINDING]"
