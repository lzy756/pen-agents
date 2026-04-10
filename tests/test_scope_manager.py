"""Tests for ScopeManager."""

from pen_agents.scope.manager import ScopeManager


class TestScopeManagerDomain:
    def test_domain_in_scope(self):
        sm = ScopeManager({"in_scope": ["http://example.com"]})
        ok, _ = sm.check_target("http://example.com/path")
        assert ok

    def test_subdomain_in_scope(self):
        sm = ScopeManager({"in_scope": ["http://example.com"]})
        ok, _ = sm.check_target("http://sub.example.com")
        assert ok

    def test_different_domain_out_of_scope(self):
        sm = ScopeManager({"in_scope": ["http://example.com"]})
        ok, _ = sm.check_target("http://evil.com")
        assert not ok

    def test_explicit_out_of_scope(self):
        sm = ScopeManager({
            "in_scope": ["http://example.com"],
            "out_of_scope": ["http://admin.example.com"],
        })
        ok, _ = sm.check_target("http://admin.example.com")
        assert not ok

    def test_empty_scope_allows_all(self):
        sm = ScopeManager({"in_scope": []})
        ok, _ = sm.check_target("http://anything.com")
        assert ok


class TestScopeManagerIP:
    def test_ip_in_scope(self):
        sm = ScopeManager({"in_scope": ["192.168.1.100"]})
        ok, _ = sm.check_target("192.168.1.100")
        assert ok

    def test_cidr_in_scope(self):
        sm = ScopeManager({"in_scope": ["10.0.0.0/24"]})
        ok, _ = sm.check_target("10.0.0.50")
        assert ok

    def test_cidr_out_of_range(self):
        sm = ScopeManager({"in_scope": ["10.0.0.0/24"]})
        ok, _ = sm.check_target("10.0.1.1")
        assert not ok


class TestScopeManagerPort:
    def test_allowed_port(self):
        sm = ScopeManager({"in_scope": ["http://example.com"], "allowed_ports": [80, 443]})
        ok, _ = sm.check_target("http://example.com:80")
        assert ok

    def test_disallowed_port(self):
        sm = ScopeManager({"in_scope": ["http://example.com"], "allowed_ports": [80, 443]})
        ok, _ = sm.check_target("http://example.com:8080")
        assert not ok


class TestValidateCommand:
    def test_command_with_in_scope_url(self):
        sm = ScopeManager({"in_scope": ["http://target.com"]})
        ok, _ = sm.validate_command("nmap http://target.com")
        assert ok

    def test_command_with_out_of_scope_url(self):
        sm = ScopeManager({"in_scope": ["http://target.com"]})
        ok, _ = sm.validate_command("nmap http://evil.com")
        assert not ok

    def test_command_with_in_scope_ip(self):
        sm = ScopeManager({"in_scope": ["192.168.1.0/24"]})
        ok, _ = sm.validate_command("nmap -sV 192.168.1.50")
        assert ok

    def test_command_without_targets(self):
        sm = ScopeManager({"in_scope": ["http://target.com"]})
        ok, _ = sm.validate_command("ls -la")
        assert ok
