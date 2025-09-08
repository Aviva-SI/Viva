import httpx
from typing import Dict, Any, List


async def basic_http_checks(target_url: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    timeout = httpx.Timeout(10.0, connect=10.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        try:
            resp = await client.get(target_url)
            if resp.status_code >= 500:
                findings.append({
                    "severity": "medium",
                    "description": f"Server error status code {resp.status_code}",
                    "vuln_ref": None,
                })
            server = resp.headers.get("server")
            if server:
                findings.append({
                    "severity": "info",
                    "description": f"Server header present: {server}",
                    "vuln_ref": None,
                })
        except Exception as exc:
            findings.append({
                "severity": "low",
                "description": f"Request error: {exc}",
                "vuln_ref": None,
            })
    return findings

