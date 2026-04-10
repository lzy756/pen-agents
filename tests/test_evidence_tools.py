"""Tests for evidence_tools module."""

import json
import os
import tempfile

from pen_agents.core.context import set_engagement_context, clear_engagement_context
from pen_agents.evidence.store import EvidenceStore
from pen_agents.tools.evidence_tools import (
    get_all_evidence,
    get_all_findings,
    query_findings,
    reset_findings,
    save_evidence,
    submit_finding,
    submit_recon_results,
    submit_scan_results,
)


class TestSubmitFinding:
    def setup_method(self):
        reset_findings()

    def test_basic_submit(self):
        result = submit_finding.invoke({
            "title": "Test SQLi",
            "vulnerability_type": "sqli",
            "severity": "HIGH",
            "description": "SQL injection in login",
            "affected_url": "http://target/login",
            "evidence": "' OR 1=1 --",
        })
        assert "[FINDING SUBMITTED]" in result
        assert "HIGH" in result
        assert len(get_all_findings()) == 1

    def test_severity_uppercased(self):
        submit_finding.invoke({
            "title": "Test",
            "vulnerability_type": "xss",
            "severity": "medium",
            "description": "desc",
            "affected_url": "http://target",
            "evidence": "evidence",
        })
        finding = get_all_findings()[0]
        assert finding["severity"] == "MEDIUM"


class TestSaveEvidence:
    def setup_method(self):
        reset_findings()

    def test_basic_save(self):
        result = save_evidence.invoke({
            "description": "nmap output",
            "content": "22/tcp open ssh",
        })
        assert "[EVIDENCE SAVED]" in result
        assert len(get_all_evidence()) == 1


class TestQueryFindings:
    def setup_method(self):
        reset_findings()

    def test_no_findings(self):
        result = query_findings.invoke({"severity_filter": "ALL"})
        assert "NO FINDINGS" in result

    def test_filter_by_severity(self):
        submit_finding.invoke({
            "title": "Critical Bug",
            "vulnerability_type": "rce",
            "severity": "CRITICAL",
            "description": "desc",
            "affected_url": "http://target",
            "evidence": "proof",
        })
        submit_finding.invoke({
            "title": "Low Bug",
            "vulnerability_type": "info",
            "severity": "LOW",
            "description": "desc",
            "affected_url": "http://target",
            "evidence": "proof",
        })
        result = query_findings.invoke({"severity_filter": "CRITICAL"})
        assert "Critical Bug" in result
        assert "Low Bug" not in result


class TestSubmitReconResults:
    def test_marker_format(self):
        result = submit_recon_results.invoke({
            "technologies": "PHP, Apache, MySQL",
            "open_ports": "80/http, 443/https",
            "directories": "/admin, /login, /api",
            "attack_surface": "Web app with login form",
        })
        assert "[RECON_RESULTS_SUBMITTED]" in result
        json_str = result.split("[RECON_RESULTS_SUBMITTED]", 1)[1]
        data = json.loads(json_str)
        assert "PHP" in data["technologies"]
        assert "80/http" in data["open_ports"]


class TestSubmitScanResults:
    def test_json_vulnerabilities(self):
        vulns = json.dumps([{"type": "sqli", "location": "/login?user=", "confidence": "HIGH"}])
        result = submit_scan_results.invoke({
            "vulnerabilities": vulns,
            "summary": "Found 1 SQL injection",
        })
        assert "[SCAN_RESULTS_SUBMITTED]" in result
        data = json.loads(result.split("[SCAN_RESULTS_SUBMITTED]", 1)[1])
        assert data["vulnerabilities"][0]["type"] == "sqli"

    def test_plain_text_vulnerabilities(self):
        result = submit_scan_results.invoke({
            "vulnerabilities": "Found potential XSS",
            "summary": "XSS candidate",
        })
        assert "[SCAN_RESULTS_SUBMITTED]" in result


class TestEvidenceStoreDualWrite:
    def setup_method(self):
        reset_findings()
        self.db_path = os.path.join(tempfile.gettempdir(), "test_dual_write.db")
        # Remove stale db from previous runs
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)
        store = EvidenceStore(self.db_path)
        # Use contextvars-based injection
        from pen_agents.scope.manager import ScopeManager
        scope_mgr = ScopeManager({"in_scope": ["http://target"], "out_of_scope": []})
        set_engagement_context(scope_mgr, store, "PT-test")

    def teardown_method(self):
        reset_findings()
        clear_engagement_context()
        if os.path.exists(self.db_path):
            try:
                os.unlink(self.db_path)
            except OSError:
                pass

    def test_finding_persisted_to_sqlite(self):
        submit_finding.invoke({
            "title": "Dual Write Test",
            "vulnerability_type": "sqli",
            "severity": "HIGH",
            "description": "test",
            "affected_url": "http://target",
            "evidence": "proof",
        })
        # Check in-memory
        assert len(get_all_findings()) == 1
        # Check SQLite
        store = EvidenceStore(self.db_path)
        db_findings = store.get_findings("PT-test")
        assert len(db_findings) == 1
        assert db_findings[0]["title"] == "Dual Write Test"
