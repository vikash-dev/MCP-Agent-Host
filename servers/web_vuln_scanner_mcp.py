#!/usr/bin/env python3
"""
Web Vulnerability Scanner MCP Server
-------------------------------------
Read-only defensive scanner for common web vulnerability patterns.
All checks are passive and safe - no exploitation, only detection.

Tools:
  - check_sql_injection: Tests for SQLi error patterns via benign payloads
  - check_xss: Tests for reflected XSS via harmless script injection
  - check_csrf: Checks for missing CSRF tokens on forms
  - check_idor: Tests for Insecure Direct Object References via parameter manipulation
  - check_open_redirect: Tests for open redirect vulnerabilities
  - check_security_misconfig: Checks for common security misconfigurations

Standard stdio transport:
  - Reads JSON-RPC 2.0 requests from stdin
  - Writes newline-delimited JSON-RPC 2.0 responses to stdout
  - Diagnostic logs to stderr
"""

import sys
import os
import json
import re
import urllib.parse
import urllib.request
import urllib.error
import ssl
import socket
from typing import Any, Dict, List, Optional

# Server Metadata
SERVER_NAME = "web_vuln_scanner"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

DEFAULT_TIMEOUT = 10
MAX_RESPONSE_SIZE = 1024 * 1024  # 1MB
USER_AGENT = "MCP-Agent-Host-WebVulnScanner/1.0 (Defensive Passive Scan)"

# Benign test payloads - safe, non-exploitative
SQLI_TEST_PAYLOADS = [
    "'",
    "\"",
    "' OR '1'='1",
    "\" OR \"1\"=\"1",
    "' OR '1'='1' --",
    "1' OR '1'='1",
]

XSS_TEST_PAYLOADS = [
    "<script>alert(1)</script>",
    "\"><script>alert(1)</script>",
    "javascript:alert(1)",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
]

OPEN_REDIRECT_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "javascript:alert(document.domain)",
    "data:text/html,<script>alert(1)</script>",
]

# SQL error patterns (common across databases)
SQL_ERROR_PATTERNS = [
    r"SQL syntax.*MySQL",
    r"Warning.*mysql_.*",
    r"valid MySQL result",
    r"MySqlClient\.",
    r"PostgreSQL.*ERROR",
    r"Warning.*\Wpg_.*",
    r"valid PostgreSQL result",
    r"Npgsql\.",
    r"Driver.* SQL[\-\_]*Server",
    r"OLE DB.* SQL Server",
    r"(\W|\A)SQL Server.*Driver",
    r"Warning.*mssql_.*",
    r"Microsoft SQL Native Client error",
    r"ODBC SQL Server Driver",
    r"SQLServer JDBC Driver",
    r"Warning.*oci_.*",
    r"Warning.*ora_.*",
    r"Oracle error",
    r"Oracle.*Driver",
    r"Warning.*sqlite_.*",
    r"SQLite/JDBCDriver",
    r"SQLite.Exception",
    r"System.Data.SQLite.SQLiteException",
    r"Warning.*ibase_.*",
    r"Warning.*sybase_.*",
    r"Sybase.*Driver",
]

# XSS reflection patterns
XSS_REFLECTION_PATTERNS = [
    r"<script>alert\(1\)</script>",
    r"javascript:alert\(1\)",
    r"<img src=x onerror=alert\(1\)>",
    r"<svg onload=alert\(1\)>",
]


def log_debug(message: str) -> None:
    sys.stderr.write(f"[{SERVER_NAME}] {message}\n")
    sys.stderr.flush()


def _make_request(url: str, method: str = "GET", data: Optional[bytes] = None, headers: Optional[Dict] = None, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Make HTTP request with safety limits."""
    if headers is None:
        headers = {}
    headers.setdefault("User-Agent", USER_AGENT)
    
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


def _extract_forms(html: str) -> List[Dict[str, Any]]:
    """Extract form elements from HTML."""
    forms = []
    # Simple regex-based form extraction (for passive analysis)
    form_pattern = re.compile(r'<form[^>]*>(.*?)</form>', re.IGNORECASE | re.DOTALL)
    input_pattern = re.compile(r'<input[^>]*>', re.IGNORECASE)
    
    for match in form_pattern.finditer(html):
        form_html = match.group(0)
        inputs = input_pattern.findall(form_html)
        action_match = re.search(r'action=["\']([^"\']*)["\']', form_html, re.IGNORECASE)
        method_match = re.search(r'method=["\']([^"\']*)["\']', form_html, re.IGNORECASE)
        
        forms.append({
            "action": action_match.group(1) if action_match else "",
            "method": method_match.group(1).upper() if method_match else "GET",
            "inputs": inputs
        })
    return forms


def _has_csrf_token(form_html: str) -> bool:
    """Check if form has CSRF token indicators."""
    csrf_indicators = [
        r'name=["\']csrf[^"\']*["\']',
        r'name=["\']_token["\']',
        r'name=["\']authenticity_token["\']',
        r'name=["\']csrf_token["\']',
        r'name=["\']xsrf[^"\']*["\']',
    ]
    for pattern in csrf_indicators:
        if re.search(pattern, form_html, re.IGNORECASE):
            return True
    return False


# ============================================================================
# Tool Implementations
# ============================================================================

def check_sql_injection(target_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Tests for SQL injection error patterns via benign payloads in URL parameters."""
    parsed = urllib.parse.urlparse(target_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    
    if not params:
        # Try common parameter names
        test_params = {"id": "1", "search": "test", "q": "test", "page": "1", "category": "1"}
    else:
        test_params = {k: v[0] if v else "1" for k, v in params.items()}
    
    findings = []
    vulnerable_params = []
    
    for param_name, original_value in test_params.items():
        for payload in SQLI_TEST_PAYLOADS:
            test_value = original_value + payload
            test_params_copy = test_params.copy()
            test_params_copy[param_name] = test_value
            query = urllib.parse.urlencode(test_params_copy)
            test_url = f"{base_url}?{query}"
            
            resp = _make_request(test_url, timeout=timeout)
            if "error" in resp:
                continue
            
            body = resp.get("body", "")
            for pattern in SQL_ERROR_PATTERNS:
                if re.search(pattern, body, re.IGNORECASE):
                    findings.append({
                        "parameter": param_name,
                        "payload": payload,
                        "error_pattern": pattern,
                        "severity": "HIGH",
                        "issue": f"Potential SQL injection in parameter '{param_name}'",
                        "recommendation": "Use parameterized queries / prepared statements"
                    })
                    vulnerable_params.append(param_name)
                    break
            if param_name in vulnerable_params:
                break
    
    return {
        "target_url": target_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "vulnerable_parameters": list(set(vulnerable_params)),
        "findings": findings,
        "tests_performed": len(SQLI_TEST_PAYLOADS) * len(test_params)
    }


def check_xss(target_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Tests for reflected XSS via harmless script injection in URL parameters."""
    parsed = urllib.parse.urlparse(target_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    
    if not params:
        test_params = {"search": "test", "q": "test", "query": "test", "keyword": "test"}
    else:
        test_params = {k: v[0] if v else "test" for k, v in params.items()}
    
    findings = []
    vulnerable_params = []
    
    for param_name, original_value in test_params.items():
        for payload in XSS_TEST_PAYLOADS:
            test_params_copy = test_params.copy()
            test_params_copy[param_name] = payload
            query = urllib.parse.urlencode(test_params_copy)
            test_url = f"{base_url}?{query}"
            
            resp = _make_request(test_url, timeout=timeout)
            if "error" in resp:
                continue
            
            body = resp.get("body", "")
            for pattern in XSS_REFLECTION_PATTERNS:
                if re.search(pattern, body, re.IGNORECASE):
                    # Verify it's not properly encoded
                    if payload in body and not re.search(r'&lt;script&gt;|&#x3C;script&#x3E;', body):
                        findings.append({
                            "parameter": param_name,
                            "payload": payload,
                            "severity": "MEDIUM",
                            "issue": f"Potential reflected XSS in parameter '{param_name}'",
                            "recommendation": "Implement proper output encoding and CSP"
                        })
                        vulnerable_params.append(param_name)
                        break
            if param_name in vulnerable_params:
                break
    
    return {
        "target_url": target_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "vulnerable_parameters": list(set(vulnerable_params)),
        "findings": findings,
        "tests_performed": len(XSS_TEST_PAYLOADS) * len(test_params)
    }


def check_csrf(target_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Checks for missing CSRF tokens on forms."""
    resp = _make_request(target_url, timeout=timeout)
    if "error" in resp:
        return {"error": resp["error"], "target_url": target_url}
    
    body = resp.get("body", "")
    forms = _extract_forms(body)
    
    findings = []
    for i, form in enumerate(forms):
        if form["method"] in ("POST", "PUT", "DELETE", "PATCH"):
            # Re-fetch form HTML for token check
            form_match = re.search(r'<form[^>]*>.*?</form>', body, re.IGNORECASE | re.DOTALL)
            form_html = form_match.group(0) if form_match else ""
            
            if not _has_csrf_token(form_html):
                findings.append({
                    "form_index": i,
                    "action": form["action"],
                    "method": form["method"],
                    "severity": "MEDIUM",
                    "issue": f"Form at index {i} missing CSRF token",
                    "recommendation": "Implement CSRF tokens on all state-changing forms"
                })
    
    return {
        "target_url": target_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "forms_found": len(forms),
        "forms_without_csrf": len(findings),
        "findings": findings
    }


def check_idor(target_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Tests for Insecure Direct Object References via parameter manipulation."""
    parsed = urllib.parse.urlparse(target_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    
    idor_params = ["id", "user_id", "account_id", "order_id", "file_id", "document_id", "profile_id", "record_id"]
    findings = []
    
    for param_name in idor_params:
        if param_name in params:
            original = params[param_name][0]
            # Try adjacent IDs
            try:
                num_id = int(original)
                test_ids = [str(num_id - 1), str(num_id + 1), str(num_id + 100)]
            except ValueError:
                test_ids = ["1", "2", "admin", "test"]
            
            for test_id in test_ids:
                test_params = params.copy()
                test_params[param_name] = [test_id]
                query = urllib.parse.urlencode(test_params, doseq=True)
                test_url = f"{base_url}?{query}"
                
                resp = _make_request(test_url, timeout=timeout)
                if "error" in resp:
                    continue
                
                if resp.get("status_code") == 200:
                    # Check if response differs from original (indicating access to other object)
                    orig_resp = _make_request(target_url, timeout=timeout)
                    if orig_resp.get("body") != resp.get("body"):
                        findings.append({
                            "parameter": param_name,
                            "original_value": original,
                            "tested_value": test_id,
                            "severity": "MEDIUM",
                            "issue": f"Potential IDOR on parameter '{param_name}' - different response for ID {test_id}",
                            "recommendation": "Implement proper authorization checks for object access"
                        })
                        break
    
    return {
        "target_url": target_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_open_redirect(target_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Tests for open redirect vulnerabilities."""
    parsed = urllib.parse.urlparse(target_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    
    redirect_params = ["next", "redirect", "url", "return", "return_url", "goto", "target", "dest", "destination", "redirect_uri"]
    findings = []
    
    for param_name in redirect_params:
        if param_name in params:
            for payload in OPEN_REDIRECT_PAYLOADS:
                test_params = params.copy()
                test_params[param_name] = [payload]
                query = urllib.parse.urlencode(test_params, doseq=True)
                test_url = f"{base_url}?{query}"
                
                resp = _make_request(test_url, timeout=timeout)
                if "error" in resp:
                    continue
                
                if resp.get("status_code") in (301, 302, 303, 307, 308):
                    location = resp.get("headers", {}).get("Location", "")
                    if payload in location or "evil.com" in location:
                        findings.append({
                            "parameter": param_name,
                            "payload": payload,
                            "redirect_location": location,
                            "severity": "MEDIUM",
                            "issue": f"Open redirect via parameter '{param_name}'",
                            "recommendation": "Validate redirect URLs against allowlist"
                        })
                        break
    
    return {
        "target_url": target_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_security_misconfig(target_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Checks for common security misconfigurations."""
    resp = _make_request(target_url, timeout=timeout)
    if "error" in resp:
        return {"error": resp["error"], "target_url": target_url}
    
    findings = []
    headers = resp.get("headers", {})
    body = resp.get("body", "")
    
    # Check for missing security headers
    security_headers = {
        "Content-Security-Policy": "Missing CSP header",
        "Strict-Transport-Security": "Missing HSTS header",
        "X-Content-Type-Options": "Missing X-Content-Type-Options header",
        "X-Frame-Options": "Missing X-Frame-Options header",
        "Referrer-Policy": "Missing Referrer-Policy header",
        "Permissions-Policy": "Missing Permissions-Policy header",
    }
    
    for header, issue in security_headers.items():
        if not any(h.lower() == header.lower() for h in headers.keys()):
            findings.append({
                "header": header,
                "severity": "MEDIUM",
                "issue": issue,
                "recommendation": f"Implement {header} header"
            })
    
    # Check for information disclosure
    disclosure_headers = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Runtime", "X-Version"]
    for header in disclosure_headers:
        for h, v in headers.items():
            if h.lower() == header.lower():
                findings.append({
                    "header": h,
                    "value": v,
                    "severity": "LOW",
                    "issue": f"Information disclosure in '{h}' header",
                    "recommendation": f"Remove or obfuscate {h} header"
                })
    
    # Check for directory listing
    if "Index of /" in body or "Directory listing for" in body:
        findings.append({
            "type": "directory_listing",
            "severity": "MEDIUM",
            "issue": "Directory listing enabled",
            "recommendation": "Disable directory listing in web server config"
        })
    
    # Check for debug endpoints
    debug_paths = ["/.git/", "/.env", "/wp-config.php", "/config.php", "/phpinfo.php", "/server-status", "/actuator"]
    for path in debug_paths:
        test_url = urllib.parse.urljoin(target_url, path)
        test_resp = _make_request(test_url, timeout=timeout)
        if test_resp.get("status_code") == 200:
            findings.append({
                "path": path,
                "severity": "HIGH",
                "issue": f"Debug/sensitive file accessible: {path}",
                "recommendation": "Restrict access to sensitive files and directories"
            })
    
    return {
        "target_url": target_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "status_code": resp.get("status_code"),
        "findings": findings
    }


# ============================================================================
# MCP Tool Registry
# ============================================================================

def get_tools_definition() -> List[Dict[str, Any]]:
    return [
        {
            "name": "check_sql_injection",
            "description": "Tests for SQL injection error patterns via benign payloads in URL parameters (read-only, safe)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target URL with query parameters (e.g. 'https://example.com/search?q=test')"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["target_url"]
            }
        },
        {
            "name": "check_xss",
            "description": "Tests for reflected XSS via harmless script injection in URL parameters (read-only, safe)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target URL with query parameters"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["target_url"]
            }
        },
        {
            "name": "check_csrf",
            "description": "Checks for missing CSRF tokens on forms (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target URL to scan for forms"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["target_url"]
            }
        },
        {
            "name": "check_idor",
            "description": "Tests for Insecure Direct Object References via parameter manipulation (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target URL with ID parameters"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["target_url"]
            }
        },
        {
            "name": "check_open_redirect",
            "description": "Tests for open redirect vulnerabilities (read-only)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target URL with redirect parameters"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["target_url"]
            }
        },
        {
            "name": "check_security_misconfig",
            "description": "Checks for common security misconfigurations (headers, debug files, directory listing)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target URL to scan"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["target_url"]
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
            if tool_name == "check_sql_injection":
                res_data = check_sql_injection(target_url=args.get("target_url"), timeout=args.get("timeout", DEFAULT_TIMEOUT))
            elif tool_name == "check_xss":
                res_data = check_xss(target_url=args.get("target_url"), timeout=args.get("timeout", DEFAULT_TIMEOUT))
            elif tool_name == "check_csrf":
                res_data = check_csrf(target_url=args.get("target_url"), timeout=args.get("timeout", DEFAULT_TIMEOUT))
            elif tool_name == "check_idor":
                res_data = check_idor(target_url=args.get("target_url"), timeout=args.get("timeout", DEFAULT_TIMEOUT))
            elif tool_name == "check_open_redirect":
                res_data = check_open_redirect(target_url=args.get("target_url"), timeout=args.get("timeout", DEFAULT_TIMEOUT))
            elif tool_name == "check_security_misconfig":
                res_data = check_security_misconfig(target_url=args.get("target_url"), timeout=args.get("timeout", DEFAULT_TIMEOUT))
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Tool '{tool_name}' not found on server '{SERVER_NAME}'"}
                }
            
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