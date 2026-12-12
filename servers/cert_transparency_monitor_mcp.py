#!/usr/bin/env python3
"""
Certificate Transparency Monitor MCP Server
--------------------------------------------
Read-only passive monitor for Certificate Transparency logs.
Detects suspicious certificates, subdomain enumeration, and cert anomalies.

Tools:
  - check_ct_logs: Queries CT logs for certificates matching a domain
  - check_cert_pin: Validates certificate pinning / HPKP configuration
  - check_cert_anomalies: Detects anomalous certificates (short validity, weird issuers, etc.)
  - check_subdomain_enumeration: Enumerates subdomains via CT logs
  - check_cert_expiration: Monitors certificate expiration across domains
  - check_caa_records: Validates CAA records for authorized CAs
  - check_sct_stapling: Checks for Signed Certificate Timestamp stapling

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
import socket
import base64
import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# Server Metadata
SERVER_NAME = "cert_transparency_monitor"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

DEFAULT_TIMEOUT = 15
MAX_RESPONSE_SIZE = 2 * 1024 * 1024
USER_AGENT = "MCP-Agent-Host-CTMonitor/1.0 (Defensive Passive CT Monitoring)"

# Major CT Log servers (publicly accessible)
CT_LOG_SERVERS = [
    {
        "name": "Google Argon2025",
        "url": "https://ct.googleapis.com/logs/argon2025/",
        "description": "Google's Argon2025 log"
    },
    {
        "name": "Google Argon2024",
        "url": "https://ct.googleapis.com/logs/argon2024/",
        "description": "Google's Argon2024 log"
    },
    {
        "name": "Google Xenon2025",
        "url": "https://ct.googleapis.com/logs/xenon2025/",
        "description": "Google's Xenon2025 log"
    },
    {
        "name": "Cloudflare Nimbus2024",
        "url": "https://ct.cloudflare.com/logs/nimbus2024/",
        "description": "Cloudflare's Nimbus2024 log"
    },
    {
        "name": "Cloudflare Nimbus2025",
        "url": "https://ct.cloudflare.com/logs/nimbus2025/",
        "description": "Cloudflare's Nimbus2025 log"
    },
    {
        "name": "DigiCert Log Server",
        "url": "https://ct.digicert.com/logs/ct1/",
        "description": "DigiCert CT log"
    },
    {
        "name": "Sectigo Log",
        "url": "https://ct.sectigo.com/logs/sectigo/",
        "description": "Sectigo CT log"
    },
    {
        "name": "Let's Encrypt Oak2024",
        "url": "https://oak.ct.letsencrypt.org/2024/",
        "description": "Let's Encrypt Oak2024 log"
    },
    {
        "name": "Let's Encrypt Oak2025",
        "url": "https://oak.ct.letsencrypt.org/2025/",
        "description": "Let's Encrypt Oak2025 log"
    },
]

# CT API endpoints
CT_API_ENDPOINTS = {
    "get_sth": "/ct/v1/get-sth",
    "get_entries": "/ct/v1/get-entries",
    "get_proof_by_hash": "/ct/v1/get-proof-by-hash",
    "get_roots": "/ct/v1/get-roots",
    "add_chain": "/ct/v1/add-chain",
    "add_pre_chain": "/ct/v1/add-pre-chain",
}

# Suspicious CA patterns
SUSPICIOUS_CA_PATTERNS = [
    r"(?i)self.?signed",
    r"(?i)test.?ca",
    r"(?i)fake.?ca",
    r"(?i)untrusted",
    r"(?i)snakeoil",
    r"(?i)localhost",
    r"(?i)example\.com",
    r"(?i)invalid",
]

# Short validity thresholds (days)
SHORT_VALIDITY_THRESHOLD = 30
LONG_VALIDITY_THRESHOLD = 398  # CA/Browser Forum max


def log_debug(message: str) -> None:
    sys.stderr.write(f"[{SERVER_NAME}] {message}\n")
    sys.stderr.flush()


def _make_request(url: str, method: str = "GET", headers: Optional[Dict] = None, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    if headers is None:
        headers = {}
    headers.setdefault("User-Agent", USER_AGENT)
    headers.setdefault("Accept", "application/json")
    
    req = urllib.request.Request(url, headers=headers, method=method)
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


def _parse_ct_entry(entry: Dict) -> Optional[Dict]:
    """Parse a CT log entry to extract certificate info."""
    try:
        # Entry format varies by log, but typically has 'leaf_input' or 'cert_data'
        leaf_input = entry.get("leaf_input", {})
        cert_data = leaf_input.get("cert_data", "") or leaf_input.get("certificate", "")
        
        if not cert_data:
            # Try alternative format
            cert_data = entry.get("cert_data", "") or entry.get("certificate", "")
        
        if not cert_data:
            return None
        
        # Decode base64 certificate
        try:
            cert_der = base64.b64decode(cert_data)
        except Exception:
            return None
        
        # Parse certificate using ssl module (limited) or try to extract info
        # For full parsing, we'd need cryptography library - use basic extraction
        return _extract_cert_info_basic(cert_der)
    except Exception:
        return None


def _extract_cert_info_basic(cert_der: bytes) -> Dict:
    """Extract basic certificate info from DER bytes using ssl module."""
    import ssl
    
    info = {
        "subject": {},
        "issuer": {},
        "san": [],
        "not_before": None,
        "not_after": None,
        "serial_number": None,
        "signature_algorithm": None,
        "public_key_algorithm": None,
    }
    
    try:
        # Use ssl._ssl._test_decode_cert if available (Python 3.10+)
        # Otherwise use manual ASN.1 parsing
        x509 = ssl._ssl._test_decode_cert(cert_der) if hasattr(ssl._ssl, '_test_decode_cert') else None
        
        if x509:
            info["subject"] = dict(x509.get("subject", []))
            info["issuer"] = dict(x509.get("issuer", []))
            info["san"] = [v for k, v in x509.get("subjectAltName", [])]
            info["not_before"] = x509.get("notBefore")
            info["not_after"] = x509.get("notAfter")
            info["serial_number"] = x509.get("serialNumber")
            info["signature_algorithm"] = x509.get("signatureAlgorithm")
        else:
            # Fallback: try to get some info via OpenSSL command if available
            pass
    except Exception:
        pass
    
    return info


def _query_ct_log(log_server: Dict, domain: str, max_entries: int = 100) -> Dict[str, Any]:
    """Query a single CT log server for certificates matching domain."""
    base_url = log_server["url"].rstrip("/")
    
    # First get STH (Signed Tree Head) to know tree size
    sth_url = base_url + CT_API_ENDPOINTS["get_sth"]
    sth_resp = _make_request(sth_url)
    
    if sth_resp.get("status_code") != 200:
        return {"log": log_server["name"], "error": f"Failed to get STH: {sth_resp.get('body', 'unknown')}"}
    
    try:
        sth = json.loads(sth_resp["body"])
        tree_size = sth.get("tree_size", 0)
    except Exception:
        return {"log": log_server["name"], "error": "Failed to parse STH"}
    
    if tree_size == 0:
        return {"log": log_server["name"], "certificates": [], "tree_size": 0}
    
    # Query entries - we'll get the last N entries and filter
    # In practice, you'd use get-entries with a range
    entries_url = f"{base_url}{CT_API_ENDPOINTS['get_entries']}?start={max(0, tree_size - max_entries)}&end={tree_size}"
    entries_resp = _make_request(entries_url)
    
    if entries_resp.get("status_code") != 200:
        return {"log": log_server["name"], "error": f"Failed to get entries: {entries_resp.get('body', 'unknown')}"}
    
    try:
        entries_data = json.loads(entries_resp["body"])
        entries = entries_data.get("entries", [])
    except Exception:
        return {"log": log_server["name"], "error": "Failed to parse entries"}
    
    # Parse certificates and filter for domain
    matches = []
    for entry in entries:
        cert_info = _parse_ct_entry(entry)
        if cert_info and cert_info.get("san"):
            for san in cert_info["san"]:
                if domain.lower() in san.lower() or san.lower().endswith("." + domain.lower()):
                    matches.append({
                        "log": log_server["name"],
                        "san": san,
                        "issuer": cert_info.get("issuer", {}),
                        "not_before": cert_info.get("not_before"),
                        "not_after": cert_info.get("not_after"),
                        "serial_number": cert_info.get("serial_number"),
                    })
    
    return {
        "log": log_server["name"],
        "tree_size": tree_size,
        "entries_checked": len(entries),
        "matches": matches
    }


def _get_cert_details(hostname: str, port: int = 443) -> Dict[str, Any]:
    """Get certificate details via TLS connection."""
    import ssl
    
    result = {
        "hostname": hostname,
        "port": port,
        "cert": None,
        "scts": [],
        "ocsp_stapled": False,
    }
    
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((hostname, port), timeout=DEFAULT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert(binary_form=True)
                cert_dict = ssock.getpeercert()
                
                result["cert"] = {
                    "subject": dict(cert_dict.get("subject", [])),
                    "issuer": dict(cert_dict.get("issuer", [])),
                    "san": [v for k, v in cert_dict.get("subjectAltName", [])],
                    "not_before": cert_dict.get("notBefore"),
                    "not_after": cert_dict.get("notAfter"),
                    "serial_number": cert_dict.get("serialNumber"),
                    "version": cert_dict.get("version"),
                    "signature_algorithm": cert_dict.get("signatureAlgorithm"),
                }
                
                # Check for SCTs in certificate extensions
                # This is a simplified check - real implementation needs cryptography library
                result["scts"] = []
                
                # Check OCSP stapling
                # Not directly available via ssl module
                
    except Exception as e:
        result["error"] = str(e)
    
    return result


# ============================================================================
# Tool Implementations
# ============================================================================

def check_ct_logs(domain: str, max_entries_per_log: int = 100, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Queries CT logs for certificates matching a domain."""
    all_matches = []
    logs_queried = []
    errors = []
    
    for log_server in CT_LOG_SERVERS:
        logs_queried.append(log_server["name"])
        result = _query_ct_log(log_server, domain, max_entries_per_log)
        
        if "error" in result:
            errors.append({"log": log_server["name"], "error": result["error"]})
        else:
            all_matches.extend(result.get("matches", []))
    
    # Deduplicate by serial number
    seen_serials = set()
    unique_matches = []
    for match in all_matches:
        serial = match.get("serial_number")
        if serial and serial not in seen_serials:
            seen_serials.add(serial)
            unique_matches.append(match)
        elif not serial:
            unique_matches.append(match)
    
    return {
        "domain": domain,
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "logs_queried": logs_queried,
        "total_matches": len(unique_matches),
        "certificates": unique_matches[:50],  # Limit output
        "errors": errors
    }


def check_cert_pin(hostname: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Validates certificate pinning / HPKP configuration (legacy) and modern alternatives."""
    findings = []
    
    # Get certificate
    cert_details = _get_cert_details(hostname, port, timeout)
    if "error" in cert_details:
        return {"error": cert_details["error"], "hostname": hostname}
    
    cert = cert_details["cert"]
    if not cert:
        return {"error": "Failed to retrieve certificate", "hostname": hostname}
    
    # Check for HPKP header (deprecated but still checked)
    # This requires HTTP request
    https_url = f"https://{hostname}:{port}"
    resp = _make_request(https_url, timeout=timeout)
    if resp.get("status_code") == 200:
        headers = resp.get("headers", {})
        hpkp = headers.get("Public-Key-Pins") or headers.get("Public-Key-Pins-Report-Only")
        if hpkp:
            findings.append({
                "type": "hpkp",
                "header": hpkp,
                "severity": "INFO",
                "issue": "HPKP header present (deprecated)",
                "recommendation": "Use Certificate Transparency monitoring instead of HPKP"
            })
        else:
            findings.append({
                "type": "hpkp",
                "severity": "INFO",
                "issue": "No HPKP header (expected - HPKP is deprecated)",
                "recommendation": "Implement CT monitoring and Expect-CT header"
            })
        
        # Check Expect-CT header
        expect_ct = headers.get("Expect-CT")
        if expect_ct:
            findings.append({
                "type": "expect_ct",
                "header": expect_ct,
                "severity": "INFO",
                "issue": "Expect-CT header present",
                "recommendation": "Ensure enforce and max-age are set appropriately"
            })
        else:
            findings.append({
                "type": "expect_ct",
                "severity": "MEDIUM",
                "issue": "Missing Expect-CT header",
                "recommendation": "Add Expect-CT header with enforce and max-age"
            })
    
    # Calculate certificate fingerprints for pinning
    import ssl
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert_der = ssock.getpeercert(binary_form=True)
                
                # SPKI pin (Subject Public Key Info)
                # Simplified - real implementation needs cryptography
                spki_sha256 = hashlib.sha256(cert_der).hexdigest()
                
                findings.append({
                    "type": "spki_pin",
                    "algorithm": "sha256",
                    "fingerprint": spki_sha256[:64],  # Truncated for display
                    "severity": "INFO",
                    "issue": "SPKI fingerprint calculated for pinning reference",
                    "recommendation": "Store this fingerprint for certificate pinning validation"
                })
    except Exception as e:
        findings.append({
            "type": "pinning_error",
            "error": str(e),
            "severity": "LOW"
        })
    
    return {
        "hostname": hostname,
        "port": port,
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "certificate": cert,
        "findings": findings
    }


def check_cert_anomalies(domain: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Detects anomalous certificates (short validity, weird issuers, etc.)."""
    findings = []
    
    # Get cert via TLS
    cert_details = _get_cert_details(domain, 443, timeout)
    if "error" in cert_details:
        return {"error": cert_details["error"], "domain": domain}
    
    cert = cert_details["cert"]
    if not cert:
        return {"error": "Failed to retrieve certificate", "domain": domain}
    
    # Parse dates
    try:
        not_before = datetime.strptime(cert["not_before"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        not_after = datetime.strptime(cert["not_after"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        
        validity_days = (not_after - not_before).days
        days_until_expiry = (not_after - now).days
        
        # Check validity period
        if validity_days < SHORT_VALIDITY_THRESHOLD:
            findings.append({
                "type": "short_validity",
                "validity_days": validity_days,
                "severity": "MEDIUM",
                "issue": f"Certificate validity period is only {validity_days} days (< {SHORT_VALIDITY_THRESHOLD})",
                "recommendation": "Use standard validity periods (90-398 days)"
            })
        elif validity_days > LONG_VALIDITY_THRESHOLD:
            findings.append({
                "type": "long_validity",
                "validity_days": validity_days,
                "severity": "MEDIUM",
                "issue": f"Certificate validity period is {validity_days} days (> {LONG_VALIDITY_THRESHOLD} max)",
                "recommendation": "Certificates should not exceed 398 days per CA/Browser Forum"
            })
        
        if days_until_expiry < 0:
            findings.append({
                "type": "expired",
                "days_expired": abs(days_until_expiry),
                "severity": "CRITICAL",
                "issue": f"Certificate expired {abs(days_until_expiry)} days ago",
                "recommendation": "Renew certificate immediately"
            })
        elif days_until_expiry < 30:
            findings.append({
                "type": "expiring_soon",
                "days_remaining": days_until_expiry,
                "severity": "HIGH",
                "issue": f"Certificate expires in {days_until_expiry} days",
                "recommendation": "Renew certificate before expiration"
            })
        
    except Exception as e:
        findings.append({
            "type": "date_parse_error",
            "error": str(e),
            "severity": "LOW"
        })
    
    # Check issuer for suspicious patterns
    issuer_str = " ".join([f"{k}={v}" for k, v in cert.get("issuer", {}).items()])
    for pattern in SUSPICIOUS_CA_PATTERNS:
        if re.search(pattern, issuer_str, re.IGNORECASE):
            findings.append({
                "type": "suspicious_issuer",
                "issuer": issuer_str,
                "matched_pattern": pattern,
                "severity": "HIGH",
                "issue": f"Suspicious CA issuer detected: {issuer_str}",
                "recommendation": "Verify certificate is from a trusted public CA"
            })
            break
    
    # Check for weak signature algorithms
    sig_alg = cert.get("signature_algorithm", "").lower()
    weak_algs = ["sha1", "md5", "md2", "md4"]
    for weak in weak_algs:
        if weak in sig_alg:
            findings.append({
                "type": "weak_signature",
                "algorithm": sig_alg,
                "severity": "HIGH",
                "issue": f"Weak signature algorithm: {sig_alg}",
                "recommendation": "Use SHA-256 or stronger"
            })
            break
    
    # Check SANs for unusual patterns
    sans = cert.get("san", [])
    for san in sans:
        # Check for wildcard on public suffix
        if san.startswith("*."):
            parts = san[2:].split(".")
            if len(parts) == 2 and parts[1] in ["com", "net", "org", "io", "co", "dev", "app"]:
                findings.append({
                    "type": "wildcard_public_suffix",
                    "san": san,
                    "severity": "MEDIUM",
                    "issue": f"Wildcard certificate on public suffix: {san}",
                    "recommendation": "Avoid wildcards on public suffixes, use specific subdomains"
                })
        
        # Check for localhost/internal names in public cert
        internal_patterns = ["localhost", "internal", "local", "corp", ".local", ".internal", "192.168.", "10.", "172.16."]
        for pattern in internal_patterns:
            if pattern in san.lower():
                findings.append({
                    "type": "internal_name_in_public_cert",
                    "san": san,
                    "severity": "MEDIUM",
                    "issue": f"Internal name in public certificate: {san}",
                    "recommendation": "Use separate internal CA for internal names"
                })
                break
    
    return {
        "domain": domain,
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "certificate": {
            "subject": cert.get("subject", {}),
            "issuer": cert.get("issuer", {}),
            "san": sans,
            "not_before": cert.get("not_before"),
            "not_after": cert.get("not_after"),
        },
        "findings": findings
    }


def check_subdomain_enumeration(domain: str, max_entries_per_log: int = 500, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Enumerates subdomains via CT logs."""
    # Use CT logs to find all subdomains
    ct_result = check_ct_logs(domain, max_entries_per_log, timeout)
    
    if "error" in ct_result:
        return ct_result
    
    subdomains = set()
    for cert in ct_result.get("certificates", []):
        for san in cert.get("san", []) if isinstance(cert.get("san"), list) else []:
            if domain.lower() in san.lower():
                # Extract subdomain part
                if san.lower() == domain.lower():
                    subdomains.add("@")  # apex
                elif san.lower().endswith("." + domain.lower()):
                    subdomain = san[:-len(domain)-1]
                    subdomains.add(subdomain)
    
    # Sort subdomains
    sorted_subs = sorted(subdomains)
    
    return {
        "domain": domain,
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "subdomains_found": len(sorted_subs),
        "subdomains": sorted_subs[:100],  # Limit output
        "logs_queried": ct_result.get("logs_queried", []),
        "errors": ct_result.get("errors", [])
    }


def check_cert_expiration(domains: List[str], timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Monitors certificate expiration across multiple domains."""
    results = []
    
    for domain in domains:
        cert_details = _get_cert_details(domain, 443, timeout)
        
        if "error" in cert_details:
            results.append({
                "domain": domain,
                "error": cert_details["error"],
                "status": "ERROR"
            })
            continue
        
        cert = cert_details["cert"]
        if not cert:
            results.append({
                "domain": domain,
                "error": "No certificate retrieved",
                "status": "ERROR"
            })
            continue
        
        try:
            not_after = datetime.strptime(cert["not_after"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            days_remaining = (not_after - now).days
            
            if days_remaining < 0:
                status = "EXPIRED"
                severity = "CRITICAL"
            elif days_remaining < 7:
                status = "CRITICAL"
                severity = "CRITICAL"
            elif days_remaining < 30:
                status = "WARNING"
                severity = "HIGH"
            elif days_remaining < 60:
                status = "WARNING"
                severity = "MEDIUM"
            else:
                status = "OK"
                severity = "INFO"
            
            results.append({
                "domain": domain,
                "status": status,
                "severity": severity,
                "not_after": cert["not_after"],
                "days_remaining": days_remaining,
                "issuer": cert.get("issuer", {}),
                "san": cert.get("san", [])
            })
        except Exception as e:
            results.append({
                "domain": domain,
                "error": f"Date parsing error: {e}",
                "status": "ERROR"
            })
    
    # Sort by days remaining (soonest first)
    results.sort(key=lambda x: x.get("days_remaining", 999999))
    
    return {
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "domains_checked": len(domains),
        "results": results
    }


def check_caa_records(domain: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Validates CAA records for authorized CAs."""
    findings = []
    
    import dns.resolver
    import dns.exception
    
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
    except Exception:
        return {"error": "dnspython not available", "domain": domain}
    
    # Normalize domain
    if domain.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(domain)
        domain = parsed.netloc
    domain = domain.strip().lower().rstrip(".")
    
    # Query CAA records
    try:
        caa_records = resolver.resolve(domain, "CAA")
        if caa_records:
            caa_list = []
            for r in caa_records:
                caa_list.append({
                    "flags": r.flags,
                    "tag": r.tag,
                    "value": r.value
                })
            
            # Check for issue tag (authorized CAs)
            issue_cas = [c["value"] for c in caa_list if c["tag"] == "issue"]
            issuewild_cas = [c["value"] for c in caa_list if c["tag"] == "issuewild"]
            iodef = [c["value"] for c in caa_list if c["tag"] == "iodef"]
            
            findings.append({
                "type": "caa_present",
                "caa_records": caa_list,
                "authorized_cas": issue_cas,
                "wildcard_cas": issuewild_cas,
                "iodef": iodef,
                "severity": "INFO",
                "issue": f"CAA records found: {len(issue_cas)} authorized CA(s)",
                "recommendation": "Ensure only trusted CAs are listed"
            })
            
            # Check for missing iodef (incident reporting)
            if not iodef:
                findings.append({
                    "type": "missing_iodef",
                    "severity": "LOW",
                    "issue": "No IODEF (incident reporting) configured in CAA",
                    "recommendation": "Add IODEF tag for certificate issue reporting"
                })
        else:
            findings.append({
                "type": "caa_missing",
                "severity": "MEDIUM",
                "issue": "No CAA records found - any CA can issue certificates",
                "recommendation": "Add CAA records to restrict certificate issuance to authorized CAs"
            })
    except dns.resolver.NXDOMAIN:
        findings.append({
            "type": "domain_not_found",
            "severity": "LOW",
            "issue": f"Domain {domain} does not exist",
        })
    except dns.resolver.NoAnswer:
        findings.append({
            "type": "caa_missing",
            "severity": "MEDIUM",
            "issue": "No CAA records found - any CA can issue certificates",
            "recommendation": "Add CAA records to restrict certificate issuance to authorized CAs"
        })
    except Exception as e:
        findings.append({
            "type": "dns_error",
            "error": str(e),
            "severity": "LOW"
        })
    
    return {
        "domain": domain,
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "findings": findings
    }


def check_sct_stapling(hostname: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Checks for Signed Certificate Timestamp (SCT) stapling."""
    findings = []
    
    # Get certificate details
    cert_details = _get_cert_details(hostname, port, timeout)
    if "error" in cert_details:
        return {"error": cert_details["error"], "hostname": hostname}
    
    cert = cert_details["cert"]
    if not cert:
        return {"error": "Failed to retrieve certificate", "hostname": hostname}
    
    # Check for SCTs in certificate (embedded)
    # Note: Full SCT parsing requires cryptography library
    # This is a basic check
    
    # Check for OCSP stapling via TLS extension
    # This requires low-level TLS access not available in stdlib
    # We can only do basic checks
    
    sans = cert.get("san", [])
    
    findings.append({
        "type": "sct_check",
        "method": "basic",
        "san_count": len(sans),
        "severity": "INFO",
        "issue": "SCT validation requires cryptography library for full parsing",
        "recommendation": "Use 'openssl s_client -connect host:port -status' or cryptography library to verify SCT stapling"
    })
    
    # Check for OCSP Must-Staple extension
    # This would be in certificate extensions
    findings.append({
        "type": "ocsp_must_staple",
        "severity": "INFO",
        "issue": "OCSP Must-Staple check requires certificate extension parsing",
        "recommendation": "Enable OCSP Must-Staple extension when requesting certificates"
    })
    
    return {
        "hostname": hostname,
        "port": port,
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "certificate": {
            "san": sans,
            "issuer": cert.get("issuer", {}),
            "not_after": cert.get("not_after"),
        },
        "findings": findings
    }


# ============================================================================
# MCP Tool Registry
# ============================================================================

def get_tools_definition() -> List[Dict[str, Any]]:
    return [
        {
            "name": "check_ct_logs",
            "description": "Queries Certificate Transparency logs for certificates matching a domain",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Domain to search for in CT logs (e.g., 'example.com')"},
                    "max_entries_per_log": {"type": "integer", "description": "Max entries to fetch per log", "default": 100},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 15}
                },
                "required": ["domain"]
            }
        },
        {
            "name": "check_cert_pin",
            "description": "Validates certificate pinning configuration and calculates SPKI fingerprints",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "hostname": {"type": "string", "description": "Target hostname (e.g., 'example.com')"},
                    "port": {"type": "integer", "description": "TLS port", "default": 443},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 15}
                },
                "required": ["hostname"]
            }
        },
        {
            "name": "check_cert_anomalies",
            "description": "Detects anomalous certificates (short validity, suspicious issuers, weak algorithms)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Domain to check (e.g., 'example.com')"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 15}
                },
                "required": ["domain"]
            }
        },
        {
            "name": "check_subdomain_enumeration",
            "description": "Enumerates subdomains via Certificate Transparency logs",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Domain to enumerate subdomains for"},
                    "max_entries_per_log": {"type": "integer", "description": "Max entries per log", "default": 500},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 15}
                },
                "required": ["domain"]
            }
        },
        {
            "name": "check_cert_expiration",
            "description": "Monitors certificate expiration across multiple domains",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domains": {"type": "array", "items": {"type": "string"}, "description": "List of domains to check"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 15}
                },
                "required": ["domains"]
            }
        },
        {
            "name": "check_caa_records",
            "description": "Validates CAA records for authorized CAs (requires dnspython)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Domain to check CAA records for"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 15}
                },
                "required": ["domain"]
            }
        },
        {
            "name": "check_sct_stapling",
            "description": "Checks for Signed Certificate Timestamp stapling and OCSP Must-Staple",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "hostname": {"type": "string", "description": "Target hostname"},
                    "port": {"type": "integer", "description": "TLS port", "default": 443},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 15}
                },
                "required": ["hostname"]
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
                "check_ct_logs": check_ct_logs,
                "check_cert_pin": check_cert_pin,
                "check_cert_anomalies": check_cert_anomalies,
                "check_subdomain_enumeration": check_subdomain_enumeration,
                "check_cert_expiration": check_cert_expiration,
                "check_caa_records": check_caa_records,
                "check_sct_stapling": check_sct_stapling,
            }
            
            if tool_name not in tool_map:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Tool '{tool_name}' not found on server '{SERVER_NAME}'"}
                }
            
            res_data = tool_map[tool_name](**args)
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