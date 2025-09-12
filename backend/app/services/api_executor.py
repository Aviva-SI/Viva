import asyncio
import json
import logging
import time
from typing import Dict, List, Any, Optional
from urllib.parse import urljoin, urlparse
import httpx
from bs4 import BeautifulSoup

from ..models.kg import TestTemplate
from ..models import Asset

logger = logging.getLogger(__name__)


class APIDASTExecutor:
    """API Dynamic Application Security Testing executor"""
    
    def __init__(self):
        self.client = httpx.AsyncClient(timeout=30.0, follow_redirects=True)
    
    async def __aenter__(self):
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.client.aclose()
    
    async def execute_api_tests(self, asset: Asset, templates: List[TestTemplate]) -> List[Dict[str, Any]]:
        """Execute API security tests against an asset"""
        findings = []
        
        if not asset.target_url:
            logger.error(f"No target URL for asset {asset.id}")
            return findings
        
        logger.info(f"Starting API DAST tests for {asset.target_url}")
        
        try:
            # Discover API endpoints
            endpoints = await self._discover_api_endpoints(asset)
            
            # Execute each test template
            for template in templates:
                if template.surface != "api":
                    continue
                
                logger.info(f"Executing API template: {template.template_id}")
                template_findings = await self._execute_api_template(asset, template, endpoints)
                findings.extend(template_findings)
                
                # Rate limiting between tests
                await asyncio.sleep(1)
        
        except Exception as e:
            logger.error(f"Error executing API tests: {e}")
            findings.append({
                "severity": "error",
                "description": f"API test execution error: {str(e)}",
                "vuln_ref": None,
                "evidence_ref": None
            })
        
        return findings
    
    async def _discover_api_endpoints(self, asset: Asset) -> List[Dict[str, Any]]:
        """Discover API endpoints from OpenAPI spec or common paths"""
        endpoints = []
        
        # Try to get OpenAPI spec
        if asset.openapi_url:
            try:
                response = await self.client.get(asset.openapi_url)
                if response.status_code == 200:
                    spec = response.json()
                    endpoints.extend(self._parse_openapi_spec(spec))
            except Exception as e:
                logger.warning(f"Failed to fetch OpenAPI spec: {e}")
        
        # Common API paths to test
        common_paths = [
            "/api/v1/users",
            "/api/v1/auth",
            "/api/v1/login",
            "/api/v1/logout",
            "/api/v1/profile",
            "/api/v1/admin",
            "/api/users",
            "/api/auth",
            "/api/login",
            "/api/logout",
            "/api/profile",
            "/api/admin",
            "/users",
            "/auth",
            "/login",
            "/logout",
            "/profile",
            "/admin"
        ]
        
        base_url = asset.target_url.rstrip('/')
        for path in common_paths:
            endpoints.append({
                "path": path,
                "methods": ["GET", "POST", "PUT", "DELETE", "PATCH"],
                "parameters": [],
                "headers": {},
                "body": None
            })
        
        return endpoints
    
    def _parse_openapi_spec(self, spec: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Parse OpenAPI specification to extract endpoints"""
        endpoints = []
        
        paths = spec.get("paths", {})
        for path, path_info in paths.items():
            methods = []
            for method, method_info in path_info.items():
                if method.upper() in ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]:
                    methods.append(method.upper())
            
            if methods:
                endpoints.append({
                    "path": path,
                    "methods": methods,
                    "parameters": path_info.get("parameters", []),
                    "headers": {},
                    "body": None
                })
        
        return endpoints
    
    async def _execute_api_template(self, asset: Asset, template: TestTemplate, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Execute a specific API test template"""
        findings = []
        
        try:
            if template.template_id == "API_AUTH_001":
                findings.extend(await self._test_auth_bypass(asset, endpoints))
            elif template.template_id == "API_RATE_001":
                findings.extend(await self._test_rate_limiting(asset, endpoints))
            else:
                logger.warning(f"Unknown API template: {template.template_id}")
        
        except Exception as e:
            logger.error(f"Error executing API template {template.template_id}: {e}")
            findings.append({
                "severity": "error",
                "description": f"API template execution error: {str(e)}",
                "vuln_ref": template.template_id,
                "evidence_ref": None
            })
        
        return findings
    
    async def _test_auth_bypass(self, asset: Asset, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Test for authentication bypass vulnerabilities"""
        findings = []
        base_url = asset.target_url.rstrip('/')
        
        # Authentication bypass payloads
        auth_bypass_payloads = [
            {"Authorization": "Bearer null"},
            {"Authorization": "Bearer undefined"},
            {"Authorization": "Bearer "},
            {"Authorization": "null"},
            {"Authorization": "undefined"},
            {"X-API-Key": "test"},
            {"X-API-Key": "null"},
            {"X-API-Key": "undefined"},
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Real-IP": "127.0.0.1"},
            {"X-Originating-IP": "127.0.0.1"},
            {"X-Remote-IP": "127.0.0.1"},
            {"X-Client-IP": "127.0.0.1"},
            {"X-Host": "127.0.0.1"},
            {"X-Forwarded-Host": "127.0.0.1"},
            {"X-Original-URL": "/admin"},
            {"X-Rewrite-URL": "/admin"},
            {"X-Override-URL": "/admin"},
            {"X-Original-URI": "/admin"},
            {"X-Rewrite-URI": "/admin"},
            {"X-Override-URI": "/admin"}
        ]
        
        for endpoint in endpoints:
            for method in endpoint["methods"]:
                if method in ["GET", "POST", "PUT", "DELETE", "PATCH"]:
                    for payload in auth_bypass_payloads:
                        try:
                            url = base_url + endpoint["path"]
                            
                            # Test with bypass payload
                            response = await self.client.request(
                                method=method,
                                url=url,
                                headers=payload,
                                timeout=10.0
                            )
                            
                            # Check for successful unauthorized access
                            if response.status_code == 200:
                                # Check if response contains sensitive data
                                content = response.text.lower()
                                if any(keyword in content for keyword in [
                                    "user", "admin", "profile", "dashboard", "data", "json"
                                ]):
                                    findings.append({
                                        "severity": "high",
                                        "description": f"Authentication bypass detected on {method} {endpoint['path']} with header {list(payload.keys())[0]}",
                                        "vuln_ref": "API_AUTH_001",
                                        "evidence_ref": f"URL: {url}, Header: {payload}",
                                        "risk_score": 8
                                    })
                                    break  # Found vulnerability, no need to test more payloads for this endpoint
                            
                            elif response.status_code in [401, 403]:
                                # Expected behavior - authentication required
                                continue
                            
                            elif response.status_code >= 500:
                                # Server error - might indicate vulnerability
                                findings.append({
                                    "severity": "medium",
                                    "description": f"Server error on {method} {endpoint['path']} with header {list(payload.keys())[0]} (Status: {response.status_code})",
                                    "vuln_ref": "API_AUTH_001",
                                    "evidence_ref": f"URL: {url}, Header: {payload}, Status: {response.status_code}",
                                    "risk_score": 5
                                })
                        
                        except Exception as e:
                            logger.debug(f"Error testing auth bypass on {endpoint['path']}: {e}")
                            continue
        
        return findings
    
    async def _test_rate_limiting(self, asset: Asset, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Test for rate limiting vulnerabilities"""
        findings = []
        base_url = asset.target_url.rstrip('/')
        
        for endpoint in endpoints:
            for method in endpoint["methods"]:
                if method in ["GET", "POST", "PUT", "DELETE", "PATCH"]:
                    try:
                        url = base_url + endpoint["path"]
                        
                        # Send burst of requests
                        requests_count = 100
                        start_time = time.time()
                        
                        tasks = []
                        for i in range(requests_count):
                            task = self.client.request(
                                method=method,
                                url=url,
                                timeout=10.0
                            )
                            tasks.append(task)
                        
                        responses = await asyncio.gather(*tasks, return_exceptions=True)
                        end_time = time.time()
                        
                        # Analyze responses
                        success_count = 0
                        rate_limited_count = 0
                        error_count = 0
                        rate_limit_headers = []
                        
                        for response in responses:
                            if isinstance(response, Exception):
                                error_count += 1
                                continue
                            
                            if response.status_code == 200:
                                success_count += 1
                            elif response.status_code == 429:
                                rate_limited_count += 1
                            else:
                                error_count += 1
                            
                            # Check for rate limit headers
                            for header_name in ["X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset", "Retry-After"]:
                                if header_name in response.headers:
                                    rate_limit_headers.append(f"{header_name}: {response.headers[header_name]}")
                        
                        # Calculate requests per second
                        duration = end_time - start_time
                        rps = requests_count / duration if duration > 0 else 0
                        
                        # Determine if rate limiting is working
                        if rate_limited_count == 0 and success_count > 50:
                            findings.append({
                                "severity": "medium",
                                "description": f"No rate limiting detected on {method} {endpoint['path']} - {success_count}/{requests_count} requests succeeded at {rps:.2f} RPS",
                                "vuln_ref": "API_RATE_001",
                                "evidence_ref": f"URL: {url}, Success: {success_count}, Rate Limited: {rate_limited_count}, RPS: {rps:.2f}",
                                "risk_score": 6
                            })
                        
                        elif rate_limited_count > 0:
                            logger.info(f"Rate limiting detected on {endpoint['path']}: {rate_limited_count} requests rate limited")
                        
                        # Check for rate limit headers
                        if rate_limit_headers:
                            logger.info(f"Rate limit headers found on {endpoint['path']}: {rate_limit_headers}")
                    
                    except Exception as e:
                        logger.debug(f"Error testing rate limiting on {endpoint['path']}: {e}")
                        continue
        
        return findings
    
    async def _test_input_validation(self, asset: Asset, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Test for input validation vulnerabilities"""
        findings = []
        base_url = asset.target_url.rstrip('/')
        
        # Input validation payloads
        validation_payloads = [
            {"string": "test"},
            {"string": "a" * 10000},  # Long string
            {"string": "<script>alert('xss')</script>"},  # XSS
            {"string": "'; DROP TABLE users; --"},  # SQL injection
            {"string": "../../../etc/passwd"},  # Path traversal
            {"string": "null"},
            {"string": "undefined"},
            {"string": "true"},
            {"string": "false"},
            {"string": "0"},
            {"string": "1"},
            {"string": "-1"},
            {"string": "999999999"},
            {"string": "test@example.com"},
            {"string": "test@example.com' OR '1'='1"},
            {"string": "test@example.com<script>alert('xss')</script>"},
            {"string": "test@example.com../../../etc/passwd"},
            {"string": "test@example.com" + "a" * 1000}
        ]
        
        for endpoint in endpoints:
            for method in endpoint["methods"]:
                if method in ["POST", "PUT", "PATCH"]:
                    for payload in validation_payloads:
                        try:
                            url = base_url + endpoint["path"]
                            
                            response = await self.client.request(
                                method=method,
                                url=url,
                                json=payload,
                                timeout=10.0
                            )
                            
                            # Check for validation bypass
                            if response.status_code == 200:
                                content = response.text.lower()
                                if any(keyword in content for keyword in [
                                    "error", "exception", "sql", "script", "passwd", "etc"
                                ]):
                                    findings.append({
                                        "severity": "medium",
                                        "description": f"Input validation bypass detected on {method} {endpoint['path']} with payload {payload}",
                                        "vuln_ref": "API_INPUT_001",
                                        "evidence_ref": f"URL: {url}, Payload: {payload}",
                                        "risk_score": 5
                                    })
                            
                            elif response.status_code >= 500:
                                findings.append({
                                    "severity": "low",
                                    "description": f"Server error on {method} {endpoint['path']} with payload {payload} (Status: {response.status_code})",
                                    "vuln_ref": "API_INPUT_001",
                                    "evidence_ref": f"URL: {url}, Payload: {payload}, Status: {response.status_code}",
                                    "risk_score": 3
                                })
                        
                        except Exception as e:
                            logger.debug(f"Error testing input validation on {endpoint['path']}: {e}")
                            continue
        
        return findings


async def execute_api_dast(asset: Asset, templates: List[TestTemplate]) -> List[Dict[str, Any]]:
    """Standalone function to execute API DAST tests"""
    async with APIDASTExecutor() as executor:
        return await executor.execute_api_tests(asset, templates)
