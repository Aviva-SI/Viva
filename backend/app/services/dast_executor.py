import asyncio
import json
import logging
import time
from typing import Dict, List, Any, Optional
from urllib.parse import urljoin, urlparse
import httpx
from playwright.async_api import async_playwright, Browser, Page, BrowserContext
from bs4 import BeautifulSoup

from ..models.kg import TestTemplate
from ..models import Asset

logger = logging.getLogger(__name__)


class DASTExecutor:
    """Dynamic Application Security Testing executor"""
    
    def __init__(self):
        self.browser: Optional[Browser] = None
        self.context: Optional[BrowserContext] = None
        self.page: Optional[Page] = None
        self.playwright = None
    
    async def __aenter__(self):
        self.playwright = await async_playwright().start()
        self.browser = await self.playwright.chromium.launch(
            headless=True,
            args=[
                '--no-sandbox',
                '--disable-dev-shm-usage',
                '--disable-gpu',
                '--disable-web-security',
                '--disable-features=VizDisplayCompositor'
            ]
        )
        self.context = await self.browser.new_context(
            user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
            viewport={'width': 1920, 'height': 1080}
        )
        self.page = await self.context.new_page()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.page:
            await self.page.close()
        if self.context:
            await self.context.close()
        if self.browser:
            await self.browser.close()
        if self.playwright:
            await self.playwright.stop()
    
    async def execute_web_tests(self, asset: Asset, templates: List[TestTemplate]) -> List[Dict[str, Any]]:
        """Execute web security tests against an asset"""
        findings = []
        
        if not asset.target_url:
            logger.error(f"No target URL for asset {asset.id}")
            return findings
        
        logger.info(f"Starting web DAST tests for {asset.target_url}")
        
        try:
            # Navigate to the target URL
            await self.page.goto(asset.target_url, wait_until='networkidle', timeout=30000)
            
            # Execute each test template
            for template in templates:
                if template.surface != "web":
                    continue
                
                logger.info(f"Executing template: {template.template_id}")
                template_findings = await self._execute_template(asset, template)
                findings.extend(template_findings)
                
                # Rate limiting between tests
                await asyncio.sleep(1)
        
        except Exception as e:
            logger.error(f"Error executing web tests: {e}")
            findings.append({
                "severity": "error",
                "description": f"Test execution error: {str(e)}",
                "vuln_ref": None,
                "evidence_ref": None
            })
        
        return findings
    
    async def _execute_template(self, asset: Asset, template: TestTemplate) -> List[Dict[str, Any]]:
        """Execute a specific test template"""
        findings = []
        
        try:
            if template.template_id == "OWASP_A01_001":
                findings.extend(await self._test_directory_traversal(asset))
            elif template.template_id == "OWASP_A03_001":
                findings.extend(await self._test_sql_injection(asset))
            elif template.template_id == "OWASP_A05_001":
                findings.extend(await self._test_information_disclosure(asset))
            else:
                logger.warning(f"Unknown template: {template.template_id}")
        
        except Exception as e:
            logger.error(f"Error executing template {template.template_id}: {e}")
            findings.append({
                "severity": "error",
                "description": f"Template execution error: {str(e)}",
                "vuln_ref": template.template_id,
                "evidence_ref": None
            })
        
        return findings
    
    async def _test_directory_traversal(self, asset: Asset) -> List[Dict[str, Any]]:
        """Test for directory traversal vulnerabilities"""
        findings = []
        base_url = asset.target_url.rstrip('/')
        
        # Common directory traversal payloads
        payloads = [
            "../../../etc/passwd",
            "..%2F..%2F..%2Fetc%2Fpasswd",
            "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
            "....//....//....//etc/passwd",
            "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd"
        ]
        
        # Common file parameters
        file_params = ["file", "path", "page", "include", "doc", "document", "folder", "dir", "directory"]
        
        for param in file_params:
            for payload in payloads:
                try:
                    # Test URL parameter
                    test_url = f"{base_url}?{param}={payload}"
                    response = await self.page.goto(test_url, wait_until='networkidle', timeout=10000)
                    
                    if response and response.status == 200:
                        content = await self.page.content()
                        
                        # Check for file content indicators
                        if any(indicator in content.lower() for indicator in [
                            "root:x:0:0",  # /etc/passwd content
                            "localhost",   # hosts file content
                            "windows",     # Windows system files
                            "system32"     # Windows system files
                        ]):
                            findings.append({
                                "severity": "high",
                                "description": f"Directory traversal vulnerability detected in parameter '{param}' with payload '{payload}'",
                                "vuln_ref": "OWASP_A01_001",
                                "evidence_ref": f"URL: {test_url}",
                                "risk_score": 8
                            })
                            break  # Found vulnerability, no need to test more payloads for this param
                
                except Exception as e:
                    logger.debug(f"Error testing {param}={payload}: {e}")
                    continue
        
        return findings
    
    async def _test_sql_injection(self, asset: Asset) -> List[Dict[str, Any]]:
        """Test for SQL injection vulnerabilities"""
        findings = []
        
        try:
            # Get all forms on the page
            forms = await self.page.query_selector_all('form')
            
            for form in forms:
                # Get all input fields
                inputs = await form.query_selector_all('input, textarea, select')
                
                if not inputs:
                    continue
                
                # SQL injection payloads
                payloads = [
                    "' OR '1'='1",
                    "'; DROP TABLE users; --",
                    "' UNION SELECT 1,2,3 --",
                    "1' AND (SELECT COUNT(*) FROM information_schema.tables) > 0 --",
                    "admin'--",
                    "admin'/*",
                    "' OR 1=1#"
                ]
                
                for payload in payloads:
                    try:
                        # Fill form with payload
                        for input_elem in inputs:
                            input_type = await input_elem.get_attribute('type')
                            if input_type in ['text', 'email', 'password', 'search']:
                                await input_elem.fill(payload)
                        
                        # Submit form
                        await form.evaluate('form => form.submit()')
                        await self.page.wait_for_load_state('networkidle', timeout=10000)
                        
                        # Check for SQL error indicators
                        content = await self.page.content()
                        if any(error in content.lower() for error in [
                            'sql syntax',
                            'mysql error',
                            'postgresql error',
                            'sqlite error',
                            'ora-',
                            'microsoft ole db',
                            'sql server',
                            'syntax error',
                            'mysql_fetch',
                            'warning: mysql',
                            'valid mysql result',
                            'myodbc sql driver',
                            'sql command not properly ended',
                            'sql server driver',
                            'sqlite3.operationalerror',
                            'sqlalchemy.exc',
                            'psycopg2.errors'
                        ]):
                            findings.append({
                                "severity": "high",
                                "description": f"SQL injection vulnerability detected with payload '{payload}'",
                                "vuln_ref": "OWASP_A03_001",
                                "evidence_ref": f"Payload: {payload}",
                                "risk_score": 9
                            })
                            break  # Found vulnerability, no need to test more payloads
                    
                    except Exception as e:
                        logger.debug(f"Error testing SQL injection payload {payload}: {e}")
                        continue
        
        except Exception as e:
            logger.error(f"Error in SQL injection test: {e}")
        
        return findings
    
    async def _test_information_disclosure(self, asset: Asset) -> List[Dict[str, Any]]:
        """Test for information disclosure vulnerabilities"""
        findings = []
        base_url = asset.target_url.rstrip('/')
        
        # Common information disclosure paths
        disclosure_paths = [
            "/.git/config",
            "/.env",
            "/backup.sql",
            "/admin",
            "/phpinfo.php",
            "/server-status",
            "/.htaccess",
            "/web.config",
            "/robots.txt",
            "/sitemap.xml",
            "/.well-known/security.txt",
            "/api/docs",
            "/swagger.json",
            "/openapi.json"
        ]
        
        for path in disclosure_paths:
            try:
                test_url = base_url + path
                response = await self.page.goto(test_url, wait_until='networkidle', timeout=10000)
                
                if response and response.status == 200:
                    content = await self.page.content()
                    
                    # Check for sensitive information
                    if path == "/.git/config" and "repositoryformatversion" in content:
                        findings.append({
                            "severity": "medium",
                            "description": f"Git repository exposed at {path}",
                            "vuln_ref": "OWASP_A05_001",
                            "evidence_ref": f"URL: {test_url}",
                            "risk_score": 6
                        })
                    
                    elif path == "/.env" and any(keyword in content.lower() for keyword in [
                        "password", "secret", "key", "token", "api_key"
                    ]):
                        findings.append({
                            "severity": "high",
                            "description": f"Environment file exposed at {path}",
                            "vuln_ref": "OWASP_A05_001",
                            "evidence_ref": f"URL: {test_url}",
                            "risk_score": 8
                        })
                    
                    elif path == "/phpinfo.php" and "phpinfo()" in content:
                        findings.append({
                            "severity": "medium",
                            "description": f"PHP info page exposed at {path}",
                            "vuln_ref": "OWASP_A05_001",
                            "evidence_ref": f"URL: {test_url}",
                            "risk_score": 5
                        })
                    
                    elif path == "/admin" and any(keyword in content.lower() for keyword in [
                        "admin", "login", "dashboard", "control panel"
                    ]):
                        findings.append({
                            "severity": "low",
                            "description": f"Admin interface exposed at {path}",
                            "vuln_ref": "OWASP_A05_001",
                            "evidence_ref": f"URL: {test_url}",
                            "risk_score": 3
                        })
            
            except Exception as e:
                logger.debug(f"Error testing path {path}: {e}")
                continue
        
        # Check HTTP headers for information disclosure
        try:
            response = await self.page.goto(asset.target_url, wait_until='networkidle', timeout=10000)
            if response:
                headers = response.headers
                
                # Check for version disclosure in headers
                server_header = headers.get('server', '')
                if server_header and any(version in server_header.lower() for version in [
                    'apache/', 'nginx/', 'iis/', 'tomcat/', 'jetty/'
                ]):
                    findings.append({
                        "severity": "low",
                        "description": f"Server version disclosed in headers: {server_header}",
                        "vuln_ref": "OWASP_A05_001",
                        "evidence_ref": f"Server: {server_header}",
                        "risk_score": 2
                    })
                
                # Check for other sensitive headers
                x_powered_by = headers.get('x-powered-by', '')
                if x_powered_by:
                    findings.append({
                        "severity": "low",
                        "description": f"Technology stack disclosed in X-Powered-By header: {x_powered_by}",
                        "vuln_ref": "OWASP_A05_001",
                        "evidence_ref": f"X-Powered-By: {x_powered_by}",
                        "risk_score": 2
                    })
        
        except Exception as e:
            logger.error(f"Error checking headers: {e}")
        
        return findings
    
    async def crawl_application(self, asset: Asset, max_depth: int = 2) -> List[str]:
        """Crawl the application to discover endpoints"""
        discovered_urls = set()
        base_domain = urlparse(asset.target_url).netloc
        
        async def crawl_page(url: str, depth: int):
            if depth > max_depth or url in discovered_urls:
                return
            
            try:
                discovered_urls.add(url)
                await self.page.goto(url, wait_until='networkidle', timeout=10000)
                
                # Extract links
                links = await self.page.query_selector_all('a[href]')
                for link in links:
                    href = await link.get_attribute('href')
                    if href:
                        full_url = urljoin(url, href)
                        parsed = urlparse(full_url)
                        
                        # Only crawl same domain
                        if parsed.netloc == base_domain:
                            await crawl_page(full_url, depth + 1)
                
                # Extract form actions
                forms = await self.page.query_selector_all('form[action]')
                for form in forms:
                    action = await form.get_attribute('action')
                    if action:
                        full_url = urljoin(url, action)
                        parsed = urlparse(full_url)
                        
                        if parsed.netloc == base_domain:
                            discovered_urls.add(full_url)
            
            except Exception as e:
                logger.debug(f"Error crawling {url}: {e}")
        
        await crawl_page(asset.target_url, 0)
        return list(discovered_urls)


async def execute_web_dast(asset: Asset, templates: List[TestTemplate]) -> List[Dict[str, Any]]:
    """Standalone function to execute web DAST tests"""
    async with DASTExecutor() as executor:
        return await executor.execute_web_tests(asset, templates)
