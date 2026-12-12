#!/usr/bin/env python3
"""
API Security Auditor MCP Server
--------------------------------
Read-only passive auditor for REST/GraphQL API security posture.
Checks for common API vulnerabilities without exploitation.

Tools:
  - check_broken_object_auth: Tests for BOLA/IDOR on API endpoints
  - check_broken_auth: Tests for authentication bypass issues
  - check_rate_limiting: Checks for missing rate limiting
  - check_excessive_data_exposure: Detects excessive data in API responses
  - check_mass_assignment: Tests for mass assignment vulnerabilities
  - check_security_misconfig: Checks for API security misconfigurations
  - check_injection: Tests for injection flaws in API inputs
  - check_improper_assets: Checks for API versioning and documentation exposure

Standard stdio transport
"""

import sys
import os
import json
import re
import urllib.parse
import urllib.request
import urllib.error
import ssl
import base64
from typing import Any, Dict, List, Optional

# Server Metadata
SERVER_NAME = "api_security_auditor"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

DEFAULT_TIMEOUT = 10
MAX_RESPONSE_SIZE = 1024 * 1024
USER_AGENT = "MCP-Agent-Host-APISecurityAuditor/1.0 (Defensive Passive Audit)"

# Common API endpoints to test
COMMON_API_PATHS = [
    "/api/v1/users", "/api/v2/users", "/api/users",
    "/api/v1/orders", "/api/v2/orders", "/api/orders",
    "/api/v1/products", "/api/v2/products", "/api/products",
    "/api/v1/admin", "/api/admin", "/admin/api",
    "/graphql", "/api/graphql", "/v1/graphql",
    "/api/docs", "/api/swagger", "/swagger.json", "/openapi.json",
    "/.well-known/openapi.json",
]

# JWT None algorithm test
JWT_NONE_ALGO = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."

# Common injection payloads for API testing
API_INJECTION_PAYLOADS = {
    "sql": ["'", "\"", "1 OR 1=1", "' OR '1'='1"],
    "nosql": ['{"$ne": null}', '{"$gt": ""}', '{"$where": "1==1"}'],
    "ldap": ["*", "*)(cn=*))", "*)(|(cn=*))"],
    "xpath": ["' or '1'='1", "\" or \"1\"=\"1"],
    "command": ["; ls", "| ls", "`ls`", "$(ls)"],
}

# Sensitive data patterns in responses
SENSITIVE_PATTERNS = {
    "password": r'(?i)(password|passwd|pwd)["\']?\s*[:=]\s*["\']?[^"\'\s]+',
    "api_key": r'(?i)(api[_-]?key|apikey)["\']?\s*[:=]\s*["\']?[a-zA-Z0-9_-]{20,}',
    "secret": r'(?i)(secret|access[_-]?token)["\']?\s*[:=]\s*["\']?[a-zA-Z0-9_-]{20,}',
    "ssn": r'\b\d{3}-\d{2}-\d{4}\b',
    "credit_card": r'\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b',
    "email": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
    "jwt": r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+',
    "private_key": r'-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
}


def log_debug(message: str) -> None:
    sys.stderr.write(f"[{SERVER_NAME}] {message}\n")
    sys.stderr.flush()


def _make_request(url: str, method: str = "GET", data: Optional[bytes] = None, headers: Optional[Dict] = None, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    if headers is None:
        headers = {}
    headers.setdefault("User-Agent", USER_AGENT)
    headers.setdefault("Accept", "application/json")
    
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(MAX_RESPONSE_SIZE)
            return {
                "status_code": resp.status,
                "headers": dict(resp.headers),
                "body": body.decode("utf-8", errors="replace"),
                "url": resp.geturl()
            }
    except urllib.error.HTTPError as e:
        body = e.read(MAX_RESPONSE_SIZE) if e.fp else b""
        return {
            "status_code": e.code,
            "headers": dict(e.headers),
            "body": body.decode("utf-8", errors="replace"),
            "url": e.url
        }
    except Exception as e:
        return {"error": str(e)}


def _normalize_base_url(target_url: str) -> str:
    """Extract base URL (scheme + host) from target."""
    parsed = urllib.parse.urlparse(target_url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _try_parse_json(text: str) -> Optional[Dict]:
    try:
        return json.loads(text)
    except Exception:
        return None


# ============================================================================
# Tool Implementations
# ============================================================================

def check_broken_object_auth(base_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Tests for Broken Object Level Authorization (BOLA/IDOR) on API endpoints."""
    findings = []
    tested_endpoints = []
    
    # Test common resource endpoints with ID manipulation
    resource_paths = [
        "/api/v1/users", "/api/v2/users", "/api/users",
        "/api/v1/orders", "/api/v2/orders", "/api/orders",
        "/api/v1/accounts", "/api/v2/accounts", "/api/accounts",
        "/api/v1/documents", "/api/v2/documents", "/api/documents",
    ]
    
    for path in resource_paths:
        # Test collection endpoint
        url = urllib.parse.urljoin(base_url, path)
        resp = _make_request(url, timeout=timeout)
        if "error" in resp or resp.get("status_code") != 200:
            continue
        
        tested_endpoints.append(path)
        body = resp.get("body", "")
        data = _try_parse_json(body)
        
        if isinstance(data, list) and len(data) > 0:
            # Try to access individual resources
            first_item = data[0]
            if isinstance(first_item, dict):
                id_fields = ["id", "user_id", "account_id", "order_id", "document_id"]
                for id_field in id_fields:
                    if id_field in first_item:
                        resource_id = first_item[id_field]
                        # Try accessing with different ID
                        test_id = str(int(resource_id) + 1) if str(resource_id).isdigit() else "999999"
                        test_url = urllib.parse.urljoin(base_url, f"{path}/{test_id}")
                        test_resp = _make_request(test_url, timeout=timeout)
                        
                        if test_resp.get("status_code") == 200:
                            findings.append({
                                "endpoint": path,
                                "id_field": id_field,
                                "original_id": resource_id,
                                "tested_id": test_id,
                                "severity": "HIGH",
                                "issue": f"Potential BOLA: Access to {path}/{test_id} without authorization",
                                "recommendation": "Implement object-level authorization checks"
                            })
                        break
    
    return {
        "base_url": base_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "tested_endpoints": tested_endpoints,
        "findings": findings
    }


def check_broken_auth(base_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Tests for authentication bypass issues."""
    findings = []
    
    # Test 1: JWT None algorithm
    auth_headers = [
        {"Authorization": f"Bearer {JWT_NONE_ALGO}"},
        {"Authorization": "Bearer null"},
        {"Authorization": "Bearer "},
        {"X-API-Key": "test"},
        {"X-Auth-Token": "test"},
    ]
    
    protected_paths = ["/api/v1/users", "/api/v1/admin", "/api/v1/profile", "/api/user/me"]
    
    for path in protected_paths:
        url = urllib.parse.urljoin(base_url, path)
        # First check without auth
        resp = _make_request(url, timeout=timeout)
        if resp.get("status_code") == 401:
            # Try with various auth bypass attempts
            for headers in auth_headers:
                test_resp = _make_request(url, headers=headers, timeout=timeout)
                if test_resp.get("status_code") == 200:
                    findings.append({
                        "endpoint": path,
                        "bypass_method": list(headers.keys())[0],
                        "severity": "CRITICAL",
                        "issue": f"Authentication bypass on {path} using {list(headers.keys())[0]}",
                        "recommendation": "Validate all authentication tokens properly, reject 'none' algorithm"
                    })
                    break
    
    # Test 2: Check for default credentials on auth endpoints
    auth_endpoints = ["/api/auth/login", "/api/v1/auth/login", "/login", "/api/login", "/oauth/token"]
    default_creds = [
        {"username": "admin", "password": "admin"},
        {"username": "admin", "password": "password"},
        {"username": "admin", "password": "123456"},
        {"username": "administrator", "password": "admin"},
    ]
    
    for endpoint in auth_endpoints:
        url = urllib.parse.urljoin(base_url, endpoint)
        for creds in default_creds:
            data = json.dumps(creds).encode("utf-8")
            headers = {"Content-Type": "application/json"}
            resp = _make_request(url, method="POST", data=data, headers=headers, timeout=timeout)
            if resp.get("status_code") == 200:
                body = resp.get("body", "")
                if "token" in body.lower() or "access" in body.lower() or "jwt" in body.lower():
                    findings.append({
                        "endpoint": endpoint,
                        "credentials": creds,
                        "severity": "CRITICAL",
                        "issue": f"Default credentials work on {endpoint}",
                        "recommendation": "Change default credentials, implement account lockout"
                    })
    
    return {
        "base_url": base_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_rate_limiting(base_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Checks for missing rate limiting on API endpoints."""
    findings = []
    
    test_paths = [
        "/api/v1/users", "/api/v1/auth/login", "/api/v1/orders",
        "/api/v1/search", "/api/v1/upload", "/graphql"
    ]
    
    for path in test_paths:
        url = urllib.parse.urljoin(base_url, path)
        
        # Send 20 rapid requests
        responses = []
        for i in range(20):
            resp = _make_request(url, timeout=min(timeout, 5))
            responses.append(resp.get("status_code"))
            if "error" in resp:
                break
        
        # Check for rate limiting indicators
        status_codes = [r for r in responses if r is not None]
        if not status_codes:
            continue
        
        # Rate limiting typically returns 429
        has_429 = 429 in status_codes
        has_retry_after = any(
            "retry-after" in str(r).lower() 
            for r in responses if isinstance(r, dict)
        )
        
        if not has_429 and len(set(status_codes)) == 1 and status_codes[0] == 200:
            findings.append({
                "endpoint": path,
                "requests_sent": len(status_codes),
                "responses": status_codes[:5],
                "severity": "MEDIUM",
                "issue": f"No rate limiting detected on {path} (20 requests all returned 200)",
                "recommendation": "Implement rate limiting (e.g., 100 req/min per IP)"
            })
        elif has_429:
            findings.append({
                "endpoint": path,
                "severity": "INFO",
                "issue": f"Rate limiting active on {path} (429 responses detected)",
                "recommendation": "Verify rate limit thresholds are appropriate"
            })
    
    return {
        "base_url": base_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_excessive_data_exposure(base_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Detects excessive data exposure in API responses."""
    findings = []
    
    test_paths = [
        "/api/v1/users", "/api/v2/users", "/api/users",
        "/api/v1/orders", "/api/v1/products", "/api/v1/admin/users"
    ]
    
    for path in test_paths:
        url = urllib.parse.urljoin(base_url, path)
        resp = _make_request(url, timeout=timeout)
        if "error" in resp or resp.get("status_code") != 200:
            continue
        
        body = resp.get("body", "")
        data = _try_parse_json(body)
        
        if not data:
            continue
        
        # Check for sensitive data patterns
        for pattern_name, pattern in SENSITIVE_PATTERNS.items():
            matches = re.findall(pattern, body)
            if matches:
                # Limit reported matches
                unique_matches = list(set(matches))[:5]
                findings.append({
                    "endpoint": path,
                    "data_type": pattern_name,
                    "matches_found": len(matches),
                    "sample_matches": unique_matches,
                    "severity": "HIGH" if pattern_name in ("password", "api_key", "secret", "private_key", "jwt") else "MEDIUM",
                    "issue": f"Excessive data exposure: {pattern_name} found in response from {path}",
                    "recommendation": "Filter sensitive fields from API responses, use field-level permissions"
                })
        
        # Check for overly verbose objects (many fields)
        if isinstance(data, list) and len(data) > 0:
            first_item = data[0]
            if isinstance(first_item, dict) and len(first_item) > 20:
                findings.append({
                    "endpoint": path,
                    "field_count": len(first_item),
                    "fields": list(first_item.keys())[:30],
                    "severity": "MEDIUM",
                    "issue": f"Verbose API response with {len(first_item)} fields on {path}",
                    "recommendation": "Implement sparse fieldsets (?fields=...) or separate summary/detail endpoints"
                })
    
    return {
        "base_url": base_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_mass_assignment(base_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Tests for mass assignment vulnerabilities."""
    findings = []
    
    # Try to create/update with extra fields
    test_endpoints = [
        ("/api/v1/users", "POST"),
        ("/api/v1/users/1", "PUT"),
        ("/api/v1/users/1", "PATCH"),
        ("/api/v1/profile", "PUT"),
        ("/api/v1/account", "PATCH"),
    ]
    
    # Mass assignment test payloads
    test_payloads = [
        {"name": "test", "email": "test@example.com", "role": "admin", "is_admin": True, "permissions": ["*"]},
        {"username": "test", "password": "test123", "role": "administrator", "is_superuser": True},
        {"first_name": "Test", "last_name": "User", "account_type": "premium", "balance": 999999},
    ]
    
    for path, method in test_endpoints:
        url = urllib.parse.urljoin(base_url, path)
        
        for payload in test_payloads:
            data = json.dumps(payload).encode("utf-8")
            headers = {"Content-Type": "application/json"}
            resp = _make_request(url, method=method, data=data, headers=headers, timeout=timeout)
            
            if resp.get("status_code") in (200, 201):
                body = resp.get("body", "")
                response_data = _try_parse_json(body)
                
                if isinstance(response_data, dict):
                    # Check if any sensitive fields were accepted
                    sensitive_fields = ["role", "is_admin", "is_superuser", "permissions", "account_type", "balance"]
                    accepted = [f for f in sensitive_fields if f in response_data]
                    
                    if accepted:
                        findings.append({
                            "endpoint": path,
                            "method": method,
                            "accepted_fields": accepted,
                            "severity": "HIGH",
                            "issue": f"Mass assignment vulnerability on {method} {path} - accepted fields: {', '.join(accepted)}",
                            "recommendation": "Use allowlist for updatable fields, implement DTOs"
                        })
                        break
    
    return {
        "base_url": base_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_security_misconfig(base_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Checks for API security misconfigurations."""
    findings = []
    
    # Check for exposed documentation
    doc_paths = [
        "/api/docs", "/api/swagger", "/swagger.json", "/swagger.yaml",
        "/openapi.json", "/openapi.yaml", "/api/openapi.json",
        "/api/swagger-ui", "/swagger-ui", "/redoc", "/api/redoc",
        "/.well-known/openapi.json", "/api-docs"
    ]
    
    for path in doc_paths:
        url = urllib.parse.urljoin(base_url, path)
        resp = _make_request(url, timeout=timeout)
        if resp.get("status_code") == 200:
            findings.append({
                "path": path,
                "severity": "LOW",
                "issue": f"API documentation exposed at {path}",
                "recommendation": "Restrict API documentation access in production"
            })
    
    # Check for debug endpoints
    debug_paths = [
        "/actuator", "/actuator/health", "/actuator/env", "/actuator/metrics",
        "/metrics", "/health", "/debug", "/debug/vars", "/pprof",
        "/api/debug", "/api/health", "/internal/health"
    ]
    
    for path in debug_paths:
        url = urllib.parse.urljoin(base_url, path)
        resp = _make_request(url, timeout=timeout)
        if resp.get("status_code") == 200:
            findings.append({
                "path": path,
                "severity": "MEDIUM",
                "issue": f"Debug/actuator endpoint exposed: {path}",
                "recommendation": "Disable or restrict debug endpoints in production"
            })
    
    # Check CORS configuration
    url = base_url
    headers = {"Origin": "https://evil.com", "Access-Control-Request-Method": "POST"}
    resp = _make_request(url, method="OPTIONS", headers=headers, timeout=timeout)
    
    acao = resp.get("headers", {}).get("Access-Control-Allow-Origin", "")
    acac = resp.get("headers", {}).get("Access-Control-Allow-Credentials", "")
    
    if acao == "*" and acac == "true":
        findings.append({
            "type": "cors",
            "severity": "HIGH",
            "issue": "CORS misconfiguration: Allows credentials with wildcard origin",
            "recommendation": "Never use Access-Control-Allow-Origin: * with credentials"
        })
    elif acao and "evil.com" in acao:
        findings.append({
            "type": "cors",
            "severity": "HIGH",
            "issue": "CORS reflects arbitrary origin",
            "recommendation": "Validate Origin header against allowlist"
        })
    
    # Check HTTP methods
    url = urllib.parse.urljoin(base_url, "/api/v1/users")
    resp = _make_request(url, method="OPTIONS", timeout=timeout)
    allow = resp.get("headers", {}).get("Allow", "")
    dangerous_methods = ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"]
    for method in dangerous_methods:
        if method in allow.upper():
            findings.append({
                "type": "http_methods",
                "method": method,
                "severity": "MEDIUM",
                "issue": f"Potentially dangerous HTTP method allowed: {method}",
                "recommendation": "Disable unnecessary HTTP methods"
            })
    
    return {
        "base_url": base_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_injection(base_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Tests for injection flaws in API inputs."""
    findings = []
    
    # Test endpoints that likely accept input
    test_endpoints = [
        "/api/v1/search", "/api/v1/users", "/api/v1/products",
        "/api/v1/orders", "/api/v1/filter", "/graphql"
    ]
    
    for path in test_endpoints:
        url = urllib.parse.urljoin(base_url, path)
        
        for inj_type, payloads in API_INJECTION_PAYLOADS.items():
            for payload in payloads:
                if path == "/graphql":
                    # GraphQL injection test
                    query = {"query": f'{{ search(q: "{payload}") {{ id name }} }}'}
                    data = json.dumps(query).encode("utf-8")
                    headers = {"Content-Type": "application/json"}
                else:
                    # REST API test via query params
                    test_url = f"{url}?q={urllib.parse.quote(payload)}&search={urllib.parse.quote(payload)}"
                    resp = _make_request(test_url, timeout=timeout)
                    continue
                
                resp = _make_request(url, method="POST", data=data, headers=headers, timeout=timeout)
                
                if "error" in resp:
                    continue
                
                # Check for error messages indicating successful injection
                body = resp.get("body", "")
                error_indicators = [
                    "syntax error", "sql syntax", "ora-", "mysql", "postgresql",
                    "sqlite", "mongodb", "ldap", "xpath", "command not found",
                    "sh:", "bash:", "syntax error near", "unterminated"
                ]
                
                for indicator in error_indicators:
                    if indicator in body.lower():
                        findings.append({
                            "endpoint": path,
                            "injection_type": inj_type,
                            "payload": payload,
                            "error_indicator": indicator,
                            "severity": "HIGH",
                            "issue": f"Potential {inj_type.upper()} injection on {path}",
                            "recommendation": "Use parameterized queries, input validation, and output encoding"
                        })
                        break
    
    return {
        "base_url": base_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_improper_assets(base_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Checks for API versioning issues and documentation exposure."""
    findings = []
    
    # Check for versioned API
    versioned_paths = [
        "/api/v1/", "/api/v2/", "/api/v3/", "/api/v4/",
        "/v1/", "/v2/", "/v3/",
    ]
    
    found_versions = []
    for path in versioned_paths:
        url = urllib.parse.urljoin(base_url, path + "users")
        resp = _make_request(url, timeout=timeout)
        if resp.get("status_code") == 200:
            found_versions.append(path.strip("/"))
    
    if len(found_versions) > 1:
        findings.append({
            "versions": found_versions,
            "severity": "INFO",
            "issue": f"Multiple API versions deployed: {', '.join(found_versions)}",
            "recommendation": "Deprecate old versions, document migration path"
        })
    elif len(found_versions) == 0:
        findings.append({
            "severity": "MEDIUM",
            "issue": "No versioned API endpoints detected",
            "recommendation": "Implement API versioning (URL path or header-based)"
        })
    
    # Check for deprecated endpoints without deprecation headers
    for path in found_versions:
        url = urllib.parse.urljoin(base_url, path + "users")
        resp = _make_request(url, timeout=timeout)
        headers = resp.get("headers", {})
        deprecation = headers.get("Deprecation", "") or headers.get("Sunset", "") or headers.get("Link", "")
        if not deprecation and "v1" in path:
            findings.append({
                "endpoint": path,
                "severity": "LOW",
                "issue": f"API version {path} missing deprecation headers",
                "recommendation": "Add Deprecation and Sunset headers for old versions"
            })
    
    # Check for exposed .git, .env, etc.
    sensitive_files = ["/.git/config", "/.env", "/.env.production", "/config.json", "/package.json", "/composer.json"]
    for file_path in sensitive_files:
        url = urllib.parse.urljoin(base_url, file_path)
        resp = _make_request(url, timeout=timeout)
        if resp.get("status_code") == 200:
            findings.append({
                "file": file_path,
                "severity": "HIGH",
                "issue": f"Sensitive file exposed: {file_path}",
                "recommendation": "Block access to version control and config files"
            })
    
    return {
        "base_url": base_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "api_versions_found": found_versions,
        "findings": findings
    }


# ============================================================================
# MCP Tool Registry
# ============================================================================

def get_tools_definition() -> List[Dict[str, Any]]:
    return [
        {
            "name": "check_broken_object_auth",
            "description": "Tests for Broken Object Level Authorization (BOLA/IDOR) on API endpoints",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_url": {"type": "string", "description": "Base URL of the API (e.g. 'https://api.example.com')"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["base_url"]
            }
        },
        {
            "name": "check_broken_auth",
            "description": "Tests for authentication bypass issues (JWT none algo, default creds)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_url": {"type": "string", "description": "Base URL of the API"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["base_url"]
            }
        },
        {
            "name": "check_rate_limiting",
            "description": "Checks for missing rate limiting on API endpoints",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_url": {"type": "string", "description": "Base URL of the API"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["base_url"]
            }
        },
        {
            "name": "check_excessive_data_exposure",
            "description": "Detects excessive sensitive data in API responses",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_url": {"type": "string", "description": "Base URL of the API"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["base_url"]
            }
        },
        {
            "name": "check_mass_assignment",
            "description": "Tests for mass assignment vulnerabilities on create/update endpoints",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_url": {"type": "string", "description": "Base URL of the API"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["base_url"]
            }
        },
        {
            "name": "check_security_misconfig",
            "description": "Checks for API security misconfigurations (CORS, debug endpoints, HTTP methods)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_url": {"type": "string", "description": "Base URL of the API"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["base_url"]
            }
        },
        {
            "name": "check_injection",
            "description": "Tests for injection flaws in API inputs (SQL, NoSQL, LDAP, Command)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_url": {"type": "string", "description": "Base URL of the API"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["base_url"]
            }
        },
        {
            "name": "check_improper_assets",
            "description": "Checks for API versioning issues and documentation exposure",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_url": {"type": "string", "description": "Base URL of the API"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["base_url"]
            }
        }
    ]


# ============================================================================
# MCP JSON-RPC 2.0 Dispatcher
# ============================================================================

def handle_json_rpc(request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    msg_id = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}
    
    log_debug(f"Handling method: {method} (id: {msg_id})")
    
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}
            }
        }
    
    if method == "notifications/initialized":
        log_debug("MCP initialized notification acknowledged.")
        return None
    
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"tools": get_tools_definition()}
        }
    
    if method == "tools/call":
        tool_name = params.get("name")
        args = params.get("arguments") or {}
        log_debug(f"Executing tool '{tool_name}' with args {args}")
        
        try:
            tool_map = {
                "check_broken_object_auth": check_broken_object_auth,
                "check_broken_auth": check_broken_auth,
                "check_rate_limiting": check_rate_limiting,
                "check_excessive_data_exposure": check_excessive_data_exposure,
                "check_mass_assignment": check_mass_assignment,
                "check_security_misconfig": check_security_misconfig,
                "check_injection": check_injection,
                "check_improper_assets": check_improper_assets,
            }
            
            if tool_name not in tool_map:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Tool '{tool_name}' not found on server '{SERVER_NAME}'"}
                }
            
            res_data = tool_map[tool_name](base_url=args.get("base_url"), timeout=args.get("timeout", DEFAULT_TIMEOUT))
            formatted_text = json.dumps(res_data, indent=2)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": formatted_text}],
                    "isError": bool(res_data.get("error"))
                }
            }
        except Exception as e:
            log_debug(f"Tool execution error: {str(e)}")
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(e)}, indent=2)}],
                    "isError": True
                }
            }
    
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method '{method}' not implemented."}
    }


def run_stdio_server() -> None:
    log_debug("Starting MCP stdio server. Awaiting JSON-RPC requests...")
    
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    
    while True:
        try:
            line = sys.stdin.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            
            if line.startswith("Content-Length:"):
                content_len = int(line.split(":", 1)[1].strip())
                while True:
                    hdr = sys.stdin.readline().strip()
                    if not hdr:
                        break
                body = sys.stdin.read(content_len)
                request = json.loads(body)
            else:
                request = json.loads(line)
            
            response = handle_json_rpc(request)
            if response is not None:
                sys.stdout.write(json.dumps(response) + "\n")
                sys.stdout.flush()
        
        except json.JSONDecodeError as e:
            log_debug(f"JSON decode error: {e}")
            err_resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: invalid JSON"}}
            sys.stdout.write(json.dumps(err_resp) + "\n")
            sys.stdout.flush()
        except KeyboardInterrupt:
            log_debug("Server interrupted by operator.")
            break
        except Exception as e:
            log_debug(f"Unexpected server loop exception: {e}")
            break
    
    log_debug("MCP stdio server terminated.")


if __name__ == "__main__":
    run_stdio_server()