"""Tests for skill_loader module."""

from pen_agents.skills.skill_loader import (
    detect_skills_from_text,
    list_available_skills,
    load_skill,
    load_skills_for_context,
)


class TestDetectSkills:
    def test_sqli_detection(self):
        skills = detect_skills_from_text("Found SQL injection in login form, sqlmap confirmed")
        assert "sqli" in skills

    def test_xss_detection(self):
        skills = detect_skills_from_text("Reflected XSS via script injection in search parameter")
        assert "xss" in skills

    def test_multiple_skills(self):
        skills = detect_skills_from_text("Found SQL injection and XSS cross-site scripting vulnerabilities")
        assert "sqli" in skills
        assert "xss" in skills

    def test_no_match(self):
        skills = detect_skills_from_text("The weather is nice today")
        assert skills == []

    def test_empty_input(self):
        skills = detect_skills_from_text("")
        assert skills == []

    def test_case_insensitive(self):
        skills = detect_skills_from_text("SSRF vulnerability found in URL parameter")
        assert "ssrf" in skills

    def test_sorted_by_relevance(self):
        # Text with more sqli keywords than xss
        text = "sql injection sqli sqlmap union select database error mysql"
        skills = detect_skills_from_text(text)
        assert skills[0] == "sqli"


class TestLoadSkill:
    def test_load_existing_skill(self):
        content = load_skill("sqli")
        assert content is not None
        assert "SQL Injection" in content

    def test_load_nonexistent_skill(self):
        content = load_skill("nonexistent_skill_xyz")
        assert content is None


class TestLoadSkillsForContext:
    def test_loads_relevant_skills(self):
        result = load_skills_for_context("Found SQL injection vulnerability")
        assert "sqli" in result.upper() or "SQL" in result

    def test_max_skills_limit(self):
        # Text with many vulnerability types
        text = "sql injection xss cross-site scripting ssrf server-side request rce command injection"
        result = load_skills_for_context(text, max_skills=2)
        # Count skill sections
        sections = result.count("--- Skill Knowledge:")
        assert sections <= 2

    def test_empty_text(self):
        result = load_skills_for_context("")
        assert result == ""


class TestListAvailableSkills:
    def test_returns_skills(self):
        skills = list_available_skills()
        assert len(skills) > 0
        assert "sqli" in skills
        assert "xss" in skills
