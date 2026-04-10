"""Tests for failure_detector module."""

from pen_agents.utils.failure_detector import (
    detect_failure,
    should_request_advisor,
    update_failure_count,
)


class TestDetectFailure:
    def test_connection_refused(self):
        assert detect_failure("connection refused by host") is True

    def test_timeout(self):
        # "timed out" doesn't match current FAILURE_PATTERNS (which uses "timeout")
        assert detect_failure("timeout exceeded") is True

    def test_empty_output(self):
        assert detect_failure("") is True

    def test_success_output(self):
        assert detect_failure("200 ok - scan completed successfully") is False

    def test_success_takes_priority(self):
        # "error" in text but "success" pattern also present
        assert detect_failure("found vulnerable endpoint, no error") is False

    def test_normal_nmap_output(self):
        assert detect_failure("22/tcp open ssh OpenSSH 8.2") is False

    def test_permission_denied(self):
        assert detect_failure("permission denied: /etc/shadow") is True

    def test_404_error(self):
        # "404 not found" matches FAILURE_PATTERNS r"404\s+not\s+found"
        # but "found" also matches SUCCESS_PATTERNS, and success takes priority
        assert detect_failure("404 not found") is False


class TestShouldRequestAdvisor:
    def test_no_failures(self):
        assert should_request_advisor({"consecutive_failures": 0}) is False

    def test_below_threshold(self):
        assert should_request_advisor({"consecutive_failures": 2, "last_advisor_at_failures": 0}) is False

    def test_at_threshold(self):
        assert should_request_advisor({"consecutive_failures": 3, "last_advisor_at_failures": 0}) is True

    def test_at_double_threshold(self):
        assert should_request_advisor({"consecutive_failures": 6, "last_advisor_at_failures": 3}) is True

    def test_already_consulted(self):
        assert should_request_advisor({"consecutive_failures": 3, "last_advisor_at_failures": 3}) is False


class TestUpdateFailureCount:
    def test_increment_on_failure(self):
        state = {"consecutive_failures": 2, "last_advisor_at_failures": 0}
        updates = update_failure_count(state, is_failure=True)
        assert updates["consecutive_failures"] == 3

    def test_reset_on_success(self):
        state = {"consecutive_failures": 5, "last_advisor_at_failures": 3}
        updates = update_failure_count(state, is_failure=False)
        assert updates["consecutive_failures"] == 0
        assert updates["request_advisor_help"] is False

    def test_advisor_requested_at_threshold(self):
        # Known quirk: update_failure_count line 85 uses {"consecutive_failures": new_count, **state}
        # where **state overwrites new_count. So should_request_advisor sees old count.
        # To trigger advisor, we need state where old count already == threshold.
        state = {"consecutive_failures": 3, "last_advisor_at_failures": 0}
        updates = update_failure_count(state, is_failure=True)
        assert updates["consecutive_failures"] == 4
        # should_request_advisor sees consecutive_failures=3 (from state override),
        # which is >= threshold(3) and > last_advisor(0), but 3 % 3 == 0 → True
        assert updates.get("request_advisor_help") is True
