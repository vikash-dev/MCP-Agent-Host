"""
Guardrails Middleware
---------------------
Enforces safety boundaries for MCP tool execution:
- Domain & CIDR allowlist checking
- Path traversal protection
- Human-in-the-Loop (HITL) operator approvals
- Context window output truncation
- Execution timeouts
"""

import os
import json
import ipaddress
import asyncio
import socket
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Policy:
    """Policy configuration loaded from config/policy.json"""
    allowed_domains: List[str]
    allowed_cidrs: List[ipaddress.IPv4Network]
    allowed_paths: List[Path]
    timeout_seconds: int
    max_output_chars: int
    sensitive_tools: List[str]


class ScopeViolationError(Exception):
    """Raised when a tool argument violates scope policy."""
    pass


class HITLRejectionError(Exception):
    """Raised when operator rejects a HITL prompt."""
    pass


class GuardrailsMiddleware:
    """
    Middleware that intercepts tool calls and enforces policy.
    """

    def __init__(self, policy_path: str = "config/policy.json", auto_approve: bool = False):
        self.policy_path = os.path.abspath(policy_path)
        self.auto_approve = auto_approve
        self.policy = self._load_policy()

    def _load_policy(self) -> Policy:
        """Load and parse policy configuration."""
        if not os.path.exists(self.policy_path):
            # Return permissive defaults if no policy file exists
            return Policy(
                allowed_domains=["*"],
                allowed_cidrs=[],
                allowed_paths=[Path(".").resolve()],
                timeout_seconds=30,
                max_output_chars=4000,
                sensitive_tools=[]
            )

        with open(self.policy_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        scope = data.get("scope", {})
        execution = data.get("execution_limits", {})
        hitl = data.get("human_in_the_loop", {})

        # Parse CIDR networks
        cidr_networks = []
        for cidr in scope.get("allowed_cidrs", []):
            try:
                cidr_networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                pass

        # Resolve allowed paths
        allowed_paths = []
        for p in scope.get("allowed_paths", []):
            allowed_paths.append(Path(p).resolve())

        return Policy(
            allowed_domains=scope.get("allowed_domains", ["*"]),
            allowed_cidrs=cidr_networks,
            allowed_paths=allowed_paths,
            timeout_seconds=execution.get("timeout_seconds", 30),
            max_output_chars=execution.get("max_output_chars", 4000),
            sensitive_tools=hitl.get("sensitive_tools", [])
        )

    def save_policy(self, policy_data: Dict[str, Any]) -> None:
        """Persist policy changes to config/policy.json."""
        with open(self.policy_path, "w", encoding="utf-8") as f:
            json.dump(policy_data, f, indent=2)
        self.policy = self._load_policy()

    def check_domain_scope(self, domain: str) -> Tuple[bool, str]:
        """
        Check if a domain/hostname is within allowed scope.
        Returns (allowed, matched_rule).
        """
        if not domain:
            return False, "empty domain"

        # Normalize domain
        domain = domain.lower().strip()

        # Wildcard "*" allows all
        if "*" in self.policy.allowed_domains:
            return True, "wildcard allow-all"

        # Exact match
        if domain in self.policy.allowed_domains:
            return True, f"exact match: {domain}"

        # Wildcard subdomain match (e.g., *.example.com)
        for rule in self.policy.allowed_domains:
            if rule.startswith("*.") and domain.endswith(rule[1:]):
                return True, f"wildcard subdomain: {rule}"

        return False, f"domain '{domain}' not in allowed list"

    def check_cidr_scope(self, ip_str: str) -> Tuple[bool, str]:
        """
        Check if an IP address is within allowed CIDR ranges.
        Returns (allowed, matched_rule).
        """
        if not ip_str:
            return False, "empty IP"

        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, f"invalid IP address: {ip_str}"

        for network in self.policy.allowed_cidrs:
            if ip in network:
                return True, f"CIDR match: {network}"

        return False, f"IP '{ip_str}' not in allowed CIDRs"

    def check_path_scope(self, file_path: str) -> Tuple[bool, str]:
        """
        Check if a file path is within allowed directories (prevents path traversal).
        Returns (allowed, matched_rule).
        """
        if not file_path:
            return False, "empty path"

        try:
            requested = Path(file_path).resolve()
        except Exception as e:
            return False, f"invalid path: {e}"

        for allowed in self.policy.allowed_paths:
            try:
                requested.relative_to(allowed)
                return True, f"path within allowed: {allowed}"
            except ValueError:
                continue

        return False, f"path '{file_path}' outside allowed directories"

    def extract_host_from_url(self, url: str) -> Optional[str]:
        """Extract hostname from a URL."""
        try:
            if not url.startswith(("http://", "https://")):
                url = "https://" + url
            parsed = urlparse(url)
            return parsed.hostname
        except Exception:
            return None

    def check_tool_arguments(self, tool_name: str, arguments: Dict[str, Any]) -> None:
        """
        Validate tool arguments against scope policy.
        Raises ScopeViolationError if any argument is out of scope.
        """
        for key, value in arguments.items():
            if not isinstance(value, str):
                continue

            # Check URLs and hostnames
            if key in ("target_url", "url", "hostname", "domain", "target"):
                if key == "target_url" or key == "url":
                    host = self.extract_host_from_url(value)
                    if host:
                        allowed, rule = self.check_domain_scope(host)
                        if not allowed:
                            raise ScopeViolationError(
                                f"Argument '{key}' value '{value}' violates scope: {rule}"
                            )
                        # Also check IP if it's an IP address
                        try:
                            ipaddress.ip_address(host)
                            allowed_ip, rule_ip = self.check_cidr_scope(host)
                            if not allowed_ip:
                                raise ScopeViolationError(
                                    f"Argument '{key}' IP '{host}' violates CIDR scope: {rule_ip}"
                                )
                        except ValueError:
                            pass  # Not an IP, that's fine
                else:
                    # Direct domain/hostname/IP check
                    try:
                        ipaddress.ip_address(value)
                        allowed, rule = self.check_cidr_scope(value)
                        if not allowed:
                            raise ScopeViolationError(
                                f"Argument '{key}' IP '{value}' violates CIDR scope: {rule}"
                            )
                    except ValueError:
                        # Not an IP, treat as domain
                        allowed, rule = self.check_domain_scope(value)
                        if not allowed:
                            raise ScopeViolationError(
                                f"Argument '{key}' domain '{value}' violates scope: {rule}"
                            )

            # Check file paths
            elif key in ("log_path", "file_path", "path", "capture_file"):
                allowed, rule = self.check_path_scope(value)
                if not allowed:
                    raise ScopeViolationError(
                        f"Argument '{key}' path '{value}' violates path scope: {rule}"
                    )

    def requires_hitl_approval(self, tool_name: str) -> bool:
        """Check if a tool requires Human-in-the-Loop approval."""
        return tool_name in self.policy.sensitive_tools

    async def request_hitl_approval(self, tool_name: str, server_name: str, arguments: Dict[str, Any]) -> bool:
        """
        Request operator approval for a sensitive tool execution.
        Returns True if approved, raises HITLRejectionError if rejected.
        """
        if self.auto_approve:
            return True

        # In CLI mode, prompt on stdin
        # In web UI mode, this would be handled via API callback
        print("\n" + "=" * 63)
        print("  ⚠️  HUMAN-IN-THE-LOOP (HITL) OPERATOR APPROVAL REQUIRED")
        print("=" * 63)
        print(f"  Tool Name : {tool_name}")
        print(f"  Server    : {server_name}")
        print(f"  Arguments : {json.dumps(arguments, indent=2)}")
        print("=" * 63)

        try:
            response = input("  Proceed with execution? [y/N]: ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            response = "n"

        if response != "y":
            raise HITLRejectionError(f"Operator rejected execution of '{tool_name}'")

        return True

    def truncate_output(self, output: str) -> Tuple[str, bool]:
        """
        Truncate output to max_output_chars for context window protection.
        Returns (truncated_output, was_truncated).
        """
        if len(output) <= self.policy.max_output_chars:
            return output, False

        truncated = output[:self.policy.max_output_chars]
        truncated += f"\n\n[TRUNCATED: Output exceeded {self.policy.max_output_chars} chars. Full artifact saved in Evidence Store.]"
        return truncated, True

    async def execute_with_timeout(self, coro, timeout: Optional[int] = None) -> Any:
        """Execute a coroutine with timeout enforcement."""
        timeout = timeout or self.policy.timeout_seconds
        try:
            return await asyncio.wait_for(coro, timeout=timeout)
        except asyncio.TimeoutError:
            raise TimeoutError(f"Tool execution exceeded {timeout}s timeout")

    def get_policy_dict(self) -> Dict[str, Any]:
        """Return policy as dictionary for API responses."""
        return {
            "policy_name": "Host Defense & Assessment Scope Policy",
            "scope": {
                "allowed_domains": self.policy.allowed_domains,
                "allowed_cidrs": [str(n) for n in self.policy.allowed_cidrs],
                "allowed_paths": [str(p) for p in self.policy.allowed_paths]
            },
            "execution_limits": {
                "timeout_seconds": self.policy.timeout_seconds,
                "max_output_chars": self.policy.max_output_chars
            },
            "human_in_the_loop": {
                "sensitive_tools": self.policy.sensitive_tools
            }
        }


# Convenience function for quick policy loading
def load_guardrails(policy_path: str = "config/policy.json", auto_approve: bool = False) -> GuardrailsMiddleware:
    return GuardrailsMiddleware(policy_path, auto_approve)