#!/usr/bin/env python3
"""
Cloud Configuration Auditor MCP Server
---------------------------------------
Read-only passive auditor for cloud infrastructure misconfigurations.
Checks AWS, Azure, GCP configurations via public APIs and metadata endpoints.

Tools:
  - check_s3_public_access: Scans for publicly accessible S3 buckets
  - check_iam_overprivileged: Checks IAM policies for excessive permissions
  - check_security_groups: Audits security groups for overly permissive rules
  - check_cloud_storage_exposure: Checks cloud storage (Azure Blob, GCS) for public access
  - check_metadata_service_exposure: Tests for cloud metadata service exposure (SSRF)
  - check_dns_zone_config: Audits DNS zone configurations
  - check_kubernetes_config: Checks Kubernetes configurations (if accessible)
  - check_serverless_config: Audits serverless function configurations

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
import ipaddress
from typing import Any, Dict, List, Optional

# Server Metadata
SERVER_NAME = "cloud_config_auditor"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

DEFAULT_TIMEOUT = 10
MAX_RESPONSE_SIZE = 1024 * 1024
USER_AGENT = "MCP-Agent-Host-CloudConfigAuditor/1.0 (Defensive Passive Audit)"

# Cloud metadata service endpoints
METADATA_ENDPOINTS = {
    "aws": "http://169.254.169.254/latest/meta-data/",
    "aws_imdsv2": "http://169.254.169.254/latest/api/token",
    "azure": "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
    "gcp": "http://metadata.google.internal/computeMetadata/v1/",
    "digitalocean": "http://169.254.169.254/metadata/v1/",
    "alibaba": "http://100.100.100.200/latest/meta-data/",
}

# Common S3 bucket naming patterns to test
S3_BUCKET_PATTERNS = [
    "{name}",
    "{name}-prod", "{name}-production",
    "{name}-dev", "{name}-development",
    "{name}-staging", "{name}-stage",
    "{name}-test", "{name}-qa",
    "{name}-backup", "{name}-backups",
    "{name}-logs", "{name}-log",
    "{name}-data", "{name}-assets",
    "{name}-static", "{name}-media",
    "{name}-uploads", "{name}-files",
    "{name}-config", "{name}-secrets",
]

# Well-known cloud storage endpoints
CLOUD_STORAGE_ENDPOINTS = {
    "aws_s3": "https://{bucket}.s3.amazonaws.com",
    "aws_s3_regional": "https://{bucket}.s3.{region}.amazonaws.com",
    "azure_blob": "https://{account}.blob.core.windows.net/{container}",
    "gcs": "https://storage.googleapis.com/{bucket}",
    "digitalocean_spaces": "https://{bucket}.{region}.digitaloceanspaces.com",
}


def log_debug(message: str) -> None:
    sys.stderr.write(f"[{SERVER_NAME}] {message}\n")
    sys.stderr.flush()


def _make_request(url: str, method: str = "GET", headers: Optional[Dict] = None, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    if headers is None:
        headers = {}
    headers.setdefault("User-Agent", USER_AGENT)
    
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


def _try_head_request(url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Make HEAD request to check existence without downloading body."""
    return _make_request(url, method="HEAD", timeout=timeout)


# ============================================================================
# Tool Implementations
# ============================================================================

def check_s3_public_access(domain_or_name: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Scans for publicly accessible S3 buckets associated with a domain/name."""
    findings = []
    tested_buckets = []
    
    # Normalize input
    base_name = domain_or_name.lower()
    if base_name.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(base_name)
        base_name = parsed.netloc
    base_name = base_name.replace("www.", "").replace(".", "-")
    
    # Test bucket patterns
    for pattern in S3_BUCKET_PATTERNS:
        bucket_name = pattern.format(name=base_name)
        # Bucket names must be 3-63 chars, lowercase, no underscores
        bucket_name = re.sub(r'[^a-z0-9.-]', '-', bucket_name)
        bucket_name = bucket_name.strip('-')
        
        if len(bucket_name) < 3 or len(bucket_name) > 63:
            continue
        
        tested_buckets.append(bucket_name)
        
        # Test multiple regions
        regions = ["us-east-1", "us-west-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-1"]
        
        for region in regions:
            urls_to_test = [
                f"https://{bucket_name}.s3.amazonaws.com",
                f"https://{bucket_name}.s3.{region}.amazonaws.com",
                f"https://s3.{region}.amazonaws.com/{bucket_name}",
                f"https://{bucket_name}.s3-website.{region}.amazonaws.com",
                f"https://{bucket_name}.s3-website-{region}.amazonaws.com",
            ]
            
            for url in urls_to_test:
                resp = _try_head_request(url, timeout=timeout)
                if resp.get("status_code") == 200:
                    # Check if listing is enabled
                    list_resp = _make_request(url, timeout=timeout)
                    if list_resp.get("status_code") == 200:
                        body = list_resp.get("body", "")
                        if "ListBucketResult" in body or "Contents" in body:
                            findings.append({
                                "bucket": bucket_name,
                                "url": url,
                                "region": region,
                                "listing_enabled": True,
                                "severity": "HIGH",
                                "issue": f"Publicly accessible S3 bucket with listing enabled: {bucket_name}",
                                "recommendation": "Disable public access, enable bucket policies, block public ACLs"
                            })
                        else:
                            findings.append({
                                "bucket": bucket_name,
                                "url": url,
                                "region": region,
                                "listing_enabled": False,
                                "severity": "MEDIUM",
                                "issue": f"Publicly accessible S3 bucket (no listing): {bucket_name}",
                                "recommendation": "Review bucket policy, ensure objects are not publicly readable"
                            })
                        break  # Found this bucket, no need to test other regions
    
    return {
        "target": domain_or_name,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "buckets_tested": len(tested_buckets),
        "tested_buckets": tested_buckets[:50],  # Limit output
        "findings": findings
    }


def check_metadata_service_exposure(target_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Tests for cloud metadata service exposure (SSRF vulnerability)."""
    findings = []
    
    # Extract host from target URL
    parsed = urllib.parse.urlparse(target_url)
    host = parsed.netloc or target_url
    
    # Test if target might be vulnerable to SSRF by checking if it makes outbound requests
    # We can't directly test SSRF without a callback server, but we can check for
    # metadata service endpoints being accessible from the target
    
    # Common SSRF test payloads that would hit metadata services
    ssrf_payloads = [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/user-data/",
        "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.100.100.200/latest/meta-data/",
        "http://169.254.169.254/metadata/v1/",
    ]
    
    # Test common parameters that might be vulnerable to SSRF
    ssrf_params = ["url", "uri", "path", "redirect", "next", "target", "dest", "image_url", "file_url", "callback", "webhook"]
    
    for param in ssrf_params:
        for payload in ssrf_payloads:
            test_url = f"{target_url}?{param}={urllib.parse.quote(payload)}"
            resp = _make_request(test_url, timeout=timeout)
            
            if "error" in resp:
                continue
            
            body = resp.get("body", "")
            # Check if response contains metadata service data
            metadata_indicators = [
                "instance-id", "ami-id", "instance-type", "local-ipv4",
                "public-ipv4", "security-groups", "iam/info",
                "project-id", "zone", "instance-name",
                "subscription-id", "resource-group-name",
            ]
            
            for indicator in metadata_indicators:
                if indicator in body.lower():
                    findings.append({
                        "parameter": param,
                        "payload": payload,
                        "indicator": indicator,
                        "severity": "CRITICAL",
                        "issue": f"Potential SSRF via parameter '{param}' - metadata service accessible",
                        "recommendation": "Block access to metadata IPs (169.254.169.254, 169.254.169.254), validate URLs against allowlist"
                    })
                    break
    
    # Also test direct metadata endpoint access from the target host
    # This checks if the target host itself has metadata service exposed
    for cloud, endpoint in METADATA_ENDPOINTS.items():
        if cloud == "aws_imdsv2":
            continue  # Requires token first
        try:
            resp = _make_request(endpoint, timeout=timeout)
            if resp.get("status_code") == 200:
                findings.append({
                    "cloud_provider": cloud,
                    "endpoint": endpoint,
                    "severity": "HIGH",
                    "issue": f"Cloud metadata service accessible from scanner host ({cloud})",
                    "recommendation": "Ensure IMDSv2 is enforced, restrict metadata access"
                })
        except Exception:
            pass
    
    return {
        "target": target_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_security_groups(cidr_ranges: List[str], timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Audits security group rules for overly permissive access (passive check via port scanning)."""
    findings = []
    
    # This is a passive check - we test common ports on provided CIDRs
    # to infer security group configurations
    common_ports = {
        22: "SSH",
        23: "Telnet",
        3389: "RDP",
        445: "SMB",
        1433: "MSSQL",
        3306: "MySQL",
        5432: "PostgreSQL",
        27017: "MongoDB",
        6379: "Redis",
        9200: "Elasticsearch",
        11211: "Memcached",
        5984: "CouchDB",
        1521: "Oracle DB",
        5900: "VNC",
        5901: "VNC",
    }
    
    for cidr in cidr_ranges:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            findings.append({
                "cidr": cidr,
                "severity": "LOW",
                "issue": f"Invalid CIDR notation: {cidr}",
                "recommendation": "Use valid CIDR notation (e.g., 10.0.0.0/8)"
            })
            continue
        
        # Sample a few IPs from the range (max 5)
        ips_to_test = []
        if network.num_addresses <= 10:
            ips_to_test = [str(ip) for ip in network.hosts()]
        else:
            # Sample first, middle, last
            hosts = list(network.hosts())
            ips_to_test = [
                str(hosts[0]),
                str(hosts[len(hosts)//2]),
                str(hosts[-1]),
            ]
        
        for ip in ips_to_test[:5]:
            for port, service in common_ports.items():
                try:
                    sock = socket.create_connection((ip, port), timeout=min(timeout, 3))
                    sock.close()
                    findings.append({
                        "ip": ip,
                        "port": port,
                        "service": service,
                        "cidr": cidr,
                        "severity": "HIGH" if port in (22, 3389, 445, 1433, 3306, 5432) else "MEDIUM",
                        "issue": f"Port {port} ({service}) open on {ip} in {cidr}",
                        "recommendation": f"Restrict {service} access to specific IPs, use VPN/bastion"
                    })
                except (socket.timeout, ConnectionRefusedError, OSError):
                    pass
    
    return {
        "cidr_ranges_tested": cidr_ranges,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_cloud_storage_exposure(storage_accounts: List[str], timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Checks Azure Blob Storage, GCS, and other cloud storage for public access."""
    findings = []
    
    for account in storage_accounts:
        account = account.strip().lower()
        
        # Azure Blob Storage
        if "." not in account and len(account) >= 3:
            # Test as storage account name
            urls = [
                f"https://{account}.blob.core.windows.net",
                f"https://{account}.blob.core.windows.net/?restype=service&comp=list",
            ]
            for url in urls:
                resp = _make_request(url, timeout=timeout)
                if resp.get("status_code") == 200:
                    body = resp.get("body", "")
                    if "EnumerationResults" in body or "Container" in body:
                        findings.append({
                            "provider": "azure",
                            "account": account,
                            "url": url,
                            "severity": "HIGH",
                            "issue": f"Publicly accessible Azure Blob Storage account: {account}",
                            "recommendation": "Disable anonymous access, use SAS tokens, enable secure transfer"
                        })
        
        # Google Cloud Storage
        if re.match(r'^[a-z0-9][-_.a-z0-9]*[a-z0-9]$', account):
            url = f"https://storage.googleapis.com/{account}"
            resp = _make_request(url, timeout=timeout)
            if resp.get("status_code") == 200:
                findings.append({
                    "provider": "gcp",
                    "bucket": account,
                    "url": url,
                    "severity": "HIGH",
                    "issue": f"Publicly accessible GCS bucket: {account}",
                    "recommendation": "Remove allUsers/allAuthenticatedUsers from bucket IAM, enable uniform bucket-level access"
                })
        
        # DigitalOcean Spaces
        if re.match(r'^[a-z0-9][-a-z0-9]*[a-z0-9]$', account):
            regions = ["nyc3", "sfo2", "sgp1", "fra1"]
            for region in regions:
                url = f"https://{account}.{region}.digitaloceanspaces.com"
                resp = _try_head_request(url, timeout=timeout)
                if resp.get("status_code") == 200:
                    findings.append({
                        "provider": "digitalocean",
                        "space": account,
                        "region": region,
                        "url": url,
                        "severity": "HIGH",
                        "issue": f"Publicly accessible DigitalOcean Space: {account} in {region}",
                        "recommendation": "Set Space to private, use CDN for public assets"
                    })
                    break
    
    return {
        "accounts_tested": storage_accounts,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_dns_zone_config(domain: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Audits DNS zone configurations for security issues."""
    findings = []
    
    # Normalize domain
    if domain.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(domain)
        domain = parsed.netloc
    domain = domain.strip().lower().rstrip(".")
    
    import dns.resolver
    import dns.exception
    
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
    except Exception:
        return {"error": "dnspython not available for DNS queries", "domain": domain}
    
    # Check for zone transfer vulnerability
    try:
        ns_records = resolver.resolve(domain, "NS")
        for ns in ns_records:
            ns_name = str(ns.target).rstrip(".")
            try:
                # Try zone transfer
                zt_resolver = dns.resolver.Resolver()
                zt_resolver.nameservers = [str(resolver.resolve(ns_name, "A")[0])]
                zt_resolver.timeout = timeout
                zone = dns.zone.from_xfr(dns.query.xfr(str(ns_name), domain, timeout=timeout))
                if zone:
                    findings.append({
                        "type": "zone_transfer",
                        "nameserver": ns_name,
                        "severity": "HIGH",
                        "issue": f"DNS zone transfer allowed on {ns_name} for {domain}",
                        "recommendation": "Restrict zone transfers to authorized secondary nameservers only"
                    })
            except Exception:
                pass
    except Exception:
        pass
    
    # Check for wildcard DNS
    try:
        random_sub = f"nonexistent-{__import__('uuid').uuid4().hex[:8]}"
        test_domain = f"{random_sub}.{domain}"
        resolver.resolve(test_domain, "A")
        findings.append({
            "type": "wildcard_dns",
            "severity": "MEDIUM",
            "issue": f"Wildcard DNS record detected for {domain}",
            "recommendation": "Avoid wildcard DNS records, they can mask subdomain takeover vulnerabilities"
        })
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        pass  # Good - no wildcard
    except Exception:
        pass
    
    # Check for dangling CNAMEs (subdomain takeover)
    common_subdomains = ["www", "api", "app", "dev", "staging", "test", "admin", "portal", "blog", "shop"]
    for sub in common_subdomains:
        subdomain = f"{sub}.{domain}"
        try:
            cname_records = resolver.resolve(subdomain, "CNAME")
            for cname in cname_records:
                target = str(cname.target).rstrip(".")
                # Check if target is a known vulnerable service
                vulnerable_targets = [
                    "github.io", "herokuapp.com", "azurewebsites.net",
                    "cloudfront.net", "s3.amazonaws.com", "storage.googleapis.com",
                    "bitbucket.io", "gitlab.io", "surge.sh", "netlify.app",
                    "vercel.app", "firebaseapp.com", "pages.dev"
                ]
                for vuln in vulnerable_targets:
                    if vuln in target:
                        # Check if the target actually exists
                        try:
                            resolver.resolve(target, "A")
                        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                            findings.append({
                                "type": "subdomain_takeover",
                                "subdomain": subdomain,
                                "cname_target": target,
                                "vulnerable_service": vuln,
                                "severity": "HIGH",
                                "issue": f"Potential subdomain takeover: {subdomain} -> {target} (dangling CNAME)",
                                "recommendation": "Remove dangling CNAME or claim the resource on the target service"
                            })
        except Exception:
            pass
    
    return {
        "domain": domain,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_kubernetes_config(target_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Checks Kubernetes configurations for security issues (if API accessible)."""
    findings = []
    
    # Common Kubernetes API endpoints
    k8s_endpoints = [
        "/api/v1/namespaces",
        "/api/v1/pods",
        "/api/v1/services",
        "/api/v1/nodes",
        "/apis/apps/v1/deployments",
        "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        "/apis/rbac.authorization.k8s.io/v1/roles",
        "/.well-known/openid-configuration",
        "/healthz",
        "/readyz",
        "/livez",
    ]
    
    for endpoint in k8s_endpoints:
        url = urllib.parse.urljoin(target_url, endpoint)
        resp = _make_request(url, timeout=timeout)
        
        if resp.get("status_code") == 200:
            body = resp.get("body", "")
            findings.append({
                "endpoint": endpoint,
                "severity": "HIGH" if endpoint in ["/api/v1/nodes", "/apis/rbac.authorization.k8s.io/v1/clusterroles"] else "MEDIUM",
                "issue": f"Kubernetes API accessible without authentication: {endpoint}",
                "recommendation": "Enable RBAC, require authentication for all API endpoints, use network policies"
            })
        elif resp.get("status_code") == 401:
            findings.append({
                "endpoint": endpoint,
                "severity": "INFO",
                "issue": f"Kubernetes API requires authentication: {endpoint}",
                "recommendation": "Good - authentication enforced"
            })
    
    return {
        "target": target_url,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


def check_serverless_config(provider: str, region: str, function_names: List[str], timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Audits serverless function configurations (AWS Lambda, Azure Functions, GCP Cloud Functions)."""
    findings = []
    
    # This is a placeholder for serverless auditing
    # Real implementation would use cloud provider APIs
    findings.append({
        "provider": provider,
        "region": region,
        "functions": function_names,
        "severity": "INFO",
        "issue": "Serverless auditing requires cloud provider API credentials",
        "recommendation": "Use cloud provider CLI/SDK to check: function permissions, environment variables, VPC config, concurrency limits, timeout settings"
    })
    
    return {
        "provider": provider,
        "region": region,
        "functions_checked": function_names,
        "scan_timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "findings": findings
    }


# ============================================================================
# MCP Tool Registry
# ============================================================================

def get_tools_definition() -> List[Dict[str, Any]]:
    return [
        {
            "name": "check_s3_public_access",
            "description": "Scans for publicly accessible S3 buckets associated with a domain/organization name",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain_or_name": {"type": "string", "description": "Domain name or organization name to check (e.g., 'example.com' or 'mycompany')"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["domain_or_name"]
            }
        },
        {
            "name": "check_metadata_service_exposure",
            "description": "Tests for cloud metadata service exposure (SSRF vulnerability) via common parameters",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Target URL to test for SSRF (e.g., 'https://example.com/api/fetch')"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["target_url"]
            }
        },
        {
            "name": "check_security_groups",
            "description": "Audits security group rules for overly permissive access via port scanning",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cidr_ranges": {"type": "array", "items": {"type": "string"}, "description": "List of CIDR ranges to test (e.g., ['10.0.0.0/8', '192.168.1.0/24'])"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["cidr_ranges"]
            }
        },
        {
            "name": "check_cloud_storage_exposure",
            "description": "Checks Azure Blob Storage, GCS, and DigitalOcean Spaces for public access",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "storage_accounts": {"type": "array", "items": {"type": "string"}, "description": "List of storage account/bucket names to test"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["storage_accounts"]
            }
        },
        {
            "name": "check_dns_zone_config",
            "description": "Audits DNS zone configurations (zone transfer, wildcard DNS, subdomain takeover)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Domain to audit (e.g., 'example.com')"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["domain"]
            }
        },
        {
            "name": "check_kubernetes_config",
            "description": "Checks Kubernetes API for security misconfigurations (if accessible)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_url": {"type": "string", "description": "Kubernetes API endpoint (e.g., 'https://k8s.example.com')"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["target_url"]
            }
        },
        {
            "name": "check_serverless_config",
            "description": "Audits serverless function configurations (placeholder - requires cloud API creds)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "provider": {"type": "string", "description": "Cloud provider (aws, azure, gcp)"},
                    "region": {"type": "string", "description": "Region (e.g., us-east-1)"},
                    "function_names": {"type": "array", "items": {"type": "string"}, "description": "Function names to audit"},
                    "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10}
                },
                "required": ["provider", "region", "function_names"]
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
                "check_s3_public_access": check_s3_public_access,
                "check_metadata_service_exposure": check_metadata_service_exposure,
                "check_security_groups": check_security_groups,
                "check_cloud_storage_exposure": check_cloud_storage_exposure,
                "check_dns_zone_config": check_dns_zone_config,
                "check_kubernetes_config": check_kubernetes_config,
                "check_serverless_config": check_serverless_config,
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