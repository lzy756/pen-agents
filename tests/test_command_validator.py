"""Tests for command and code safety validators."""

from pen_agents.scope.validator import validate_command_safety, validate_python_code


class TestCommandSafety:
    def test_normal_nmap(self):
        ok, _ = validate_command_safety("nmap -sV 192.168.1.1")
        assert ok

    def test_normal_sqlmap(self):
        ok, _ = validate_command_safety('sqlmap -u "http://target/page?id=1" --batch')
        assert ok

    def test_block_rm_rf_root(self):
        ok, _ = validate_command_safety("rm -rf /")
        assert not ok

    def test_block_mkfs(self):
        ok, _ = validate_command_safety("mkfs.ext4 /dev/sda1")
        assert not ok

    def test_block_shutdown(self):
        ok, _ = validate_command_safety("shutdown -h now")
        assert not ok

    def test_block_reboot(self):
        ok, _ = validate_command_safety("reboot")
        assert not ok

    def test_block_dd(self):
        ok, _ = validate_command_safety("dd if=/dev/zero of=/dev/sda")
        assert not ok

    def test_block_iptables_flush(self):
        ok, _ = validate_command_safety("iptables -F")
        assert not ok

    def test_allow_gobuster(self):
        ok, _ = validate_command_safety("gobuster dir -u http://target -w /usr/share/wordlists/common.txt")
        assert ok


class TestPythonCodeSafety:
    def test_valid_requests_code(self):
        code = "import requests\nr = requests.get('http://target')\nprint(r.status_code)"
        ok, _ = validate_python_code(code)
        assert ok

    def test_syntax_error(self):
        ok, reason = validate_python_code("def foo(:\n  pass")
        assert not ok
        assert "Syntax" in reason

    def test_block_destructive_os_system(self):
        ok, _ = validate_python_code("import os\nos.system('rm -rf /')")
        assert not ok

    def test_block_destructive_shutil(self):
        ok, _ = validate_python_code("import shutil\nshutil.rmtree('/')")
        assert not ok

    def test_allow_normal_subprocess(self):
        code = "import subprocess\nresult = subprocess.run(['whoami'], capture_output=True)"
        ok, _ = validate_python_code(code)
        assert ok
