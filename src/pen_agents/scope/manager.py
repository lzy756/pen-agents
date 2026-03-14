"""Scope management for penetration testing authorization enforcement."""

from __future__ import annotations

import ipaddress
import logging
import re
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


class ScopeManager:
    """Manages and enforces penetration testing scope boundaries.

    Ensures all operations stay within authorized targets.
    """

    def __init__(self, scope_config: dict):
        self.in_scope: list[str] = scope_config.get("in_scope", [])
        self.out_of_scope: list[str] = scope_config.get("out_of_scope", [])
        self.allowed_ports: list[int] = scope_config.get("allowed_ports", [])
        self.notes: str = scope_config.get("notes", "")

        # Parse in-scope into networks and domains
        self._networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._domains: list[str] = []
        self._ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []

        for target in self.in_scope:
            self._parse_target(target)

        # Parse out-of-scope
        self._out_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._out_domains: list[str] = []
        for target in self.out_of_scope:
            self._parse_out_target(target)

    def _parse_target(self, target: str) -> None:
        """Parse a target string into IP, CIDR, or domain."""
        target = target.strip()
        # Try as CIDR
        try:
            network = ipaddress.ip_network(target, strict=False)
            self._networks.append(network)
            return
        except ValueError:
            pass
        # Try as IP
        try:
            ip = ipaddress.ip_address(target)
            self._ips.append(ip)
            return
        except ValueError:
            pass
        # Treat as domain (strip protocol if present)
        parsed = urlparse(target if "://" in target else f"http://{target}")
        domain = parsed.hostname or target
        self._domains.append(domain.lower())

    def _parse_out_target(self, target: str) -> None:
        """Parse out-of-scope targets."""
        target = target.strip()
        try:
            network = ipaddress.ip_network(target, strict=False)
            self._out_networks.append(network)
            return
        except ValueError:
            pass
        parsed = urlparse(target if "://" in target else f"http://{target}")
        domain = parsed.hostname or target
        self._out_domains.append(domain.lower())

    def check_target(self, target: str) -> tuple[bool, str]:
        """Check if a target is within the authorized scope.

        Returns (is_in_scope, reason).
        """
        if not self.in_scope:
            return True, "No scope restrictions configured"

        target = target.strip()

        # Extract hostname/IP from URL
        parsed = urlparse(target if "://" in target else f"http://{target}")
        hostname = parsed.hostname or target
        port = parsed.port

        # Check port restrictions
        if port and self.allowed_ports and port not in self.allowed_ports:
            return False, f"Port {port} is not in allowed ports: {self.allowed_ports}"

        # Check out-of-scope first
        if self._is_out_of_scope(hostname):
            return False, f"Target {hostname} is explicitly out of scope"

        # Check in-scope
        if self._is_in_scope(hostname):
            return True, f"Target {hostname} is in scope"

        return False, f"Target {hostname} is not in the authorized scope"

    def _is_in_scope(self, hostname: str) -> bool:
        """Check if hostname/IP is in scope."""
        # Check IP
        try:
            ip = ipaddress.ip_address(hostname)
            if ip in self._ips:
                return True
            for network in self._networks:
                if ip in network:
                    return True
        except ValueError:
            pass

        # Check domain (including subdomain matching)
        hostname_lower = hostname.lower()
        for domain in self._domains:
            if hostname_lower == domain or hostname_lower.endswith(f".{domain}"):
                return True

        return False

    def _is_out_of_scope(self, hostname: str) -> bool:
        """Check if hostname/IP is explicitly out of scope."""
        try:
            ip = ipaddress.ip_address(hostname)
            for network in self._out_networks:
                if ip in network:
                    return True
        except ValueError:
            pass

        hostname_lower = hostname.lower()
        for domain in self._out_domains:
            if hostname_lower == domain or hostname_lower.endswith(f".{domain}"):
                return True

        return False

    def validate_command(self, command: str) -> tuple[bool, str]:
        """Validate a shell command doesn't target out-of-scope systems.

        Extracts potential targets from the command and checks scope.
        Returns (is_valid, reason).
        """
        # Extract URLs from command
        url_pattern = r'https?://[^\s\'"<>]+'
        urls = re.findall(url_pattern, command)
        for url in urls:
            in_scope, reason = self.check_target(url)
            if not in_scope:
                return False, f"Command targets out-of-scope URL: {url} - {reason}"

        # Extract IP addresses from command
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ips = re.findall(ip_pattern, command)
        for ip_str in ips:
            try:
                ipaddress.ip_address(ip_str)
                in_scope, reason = self.check_target(ip_str)
                if not in_scope:
                    return False, f"Command targets out-of-scope IP: {ip_str} - {reason}"
            except ValueError:
                continue

        return True, "Command passed scope validation"
