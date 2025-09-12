#!/usr/bin/env python3
"""
MVP Testing Script for Aviva Viva
Tests the complete MVP functionality including threat feeds, executors, and mitigation engine
"""

import asyncio
import httpx
import json
import time
from datetime import datetime, timedelta
from typing import Dict, Any, List


class MVPTester:
    def __init__(self, base_url: str = "http://127.0.0.1:8000"):
        self.base_url = base_url
        self.client = httpx.AsyncClient(timeout=30.0)
        self.test_results = []
    
    async def __aenter__(self):
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.client.aclose()
    
    async def test_health_check(self) -> bool:
        """Test API health check"""
        try:
            response = await self.client.get(f"{self.base_url}/api/health")
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "ok":
                    self._log_test("Health Check", True, "API is healthy")
                    return True
            
            self._log_test("Health Check", False, f"Unexpected response: {response.text}")
            return False
        
        except Exception as e:
            self._log_test("Health Check", False, f"Error: {str(e)}")
            return False
    
    async def test_threat_feed_ingestion(self) -> bool:
        """Test threat feed ingestion"""
        try:
            # Start feed ingestion
            response = await self.client.post(f"{self.base_url}/api/feeds/ingest")
            if response.status_code != 200:
                self._log_test("Feed Ingestion Start", False, f"Failed to start ingestion: {response.text}")
                return False
            
            self._log_test("Feed Ingestion Start", True, "Feed ingestion started")
            
            # Wait a bit for ingestion to complete
            await asyncio.sleep(5)
            
            # Check ingestion status
            response = await self.client.get(f"{self.base_url}/api/feeds/ingest/status")
            if response.status_code == 200:
                data = response.json()
                total_vulns = data.get("total_vulns", 0)
                total_templates = data.get("total_templates", 0)
                
                if total_vulns > 0 or total_templates > 0:
                    self._log_test("Feed Ingestion Status", True, f"Vulns: {total_vulns}, Templates: {total_templates}")
                    return True
                else:
                    self._log_test("Feed Ingestion Status", False, "No data ingested")
                    return False
            else:
                self._log_test("Feed Ingestion Status", False, f"Failed to get status: {response.text}")
                return False
        
        except Exception as e:
            self._log_test("Feed Ingestion", False, f"Error: {str(e)}")
            return False
    
    async def test_asset_registration(self) -> Dict[str, Any]:
        """Test asset registration"""
        try:
            # Register a test web asset
            asset_data = {
                "type": "web",
                "env": "staging",
                "target_url": "https://httpbin.org",
                "labels": ["test", "mvp"]
            }
            
            response = await self.client.post(
                f"{self.base_url}/api/assets",
                json=asset_data
            )
            
            if response.status_code == 200:
                asset = response.json()
                self._log_test("Asset Registration", True, f"Asset registered with ID: {asset['id']}")
                return asset
            else:
                self._log_test("Asset Registration", False, f"Failed to register asset: {response.text}")
                return {}
        
        except Exception as e:
            self._log_test("Asset Registration", False, f"Error: {str(e)}")
            return {}
    
    async def test_consent_creation(self, asset_id: int) -> Dict[str, Any]:
        """Test consent creation"""
        try:
            now = datetime.utcnow()
            consent_data = {
                "asset_id": asset_id,
                "scope": {
                    "paths": ["surface:web", "surface:api"],
                    "methods": ["EXECUTE"]
                },
                "requester": "test@example.com",
                "approver": "approver@example.com",
                "valid_from": now.isoformat(),
                "valid_to": (now + timedelta(days=1)).isoformat()
            }
            
            response = await self.client.post(
                f"{self.base_url}/api/consents",
                json=consent_data
            )
            
            if response.status_code == 200:
                consent = response.json()
                self._log_test("Consent Creation", True, f"Consent created with ID: {consent['id']}")
                return consent
            else:
                self._log_test("Consent Creation", False, f"Failed to create consent: {response.text}")
                return {}
        
        except Exception as e:
            self._log_test("Consent Creation", False, f"Error: {str(e)}")
            return {}
    
    async def test_web_simulation(self, asset_id: int) -> Dict[str, Any]:
        """Test web security simulation"""
        try:
            simulation_data = {
                "asset_id": asset_id,
                "surface": "web",
                "intensity": "baseline"
            }
            
            response = await self.client.post(
                f"{self.base_url}/api/simulations/run",
                json=simulation_data
            )
            
            if response.status_code == 200:
                run = response.json()
                self._log_test("Web Simulation", True, f"Simulation started with ID: {run['id']}")
                return run
            else:
                self._log_test("Web Simulation", False, f"Failed to start simulation: {response.text}")
                return {}
        
        except Exception as e:
            self._log_test("Web Simulation", False, f"Error: {str(e)}")
            return {}
    
    async def test_api_simulation(self, asset_id: int) -> Dict[str, Any]:
        """Test API security simulation"""
        try:
            simulation_data = {
                "asset_id": asset_id,
                "surface": "api",
                "intensity": "baseline"
            }
            
            response = await self.client.post(
                f"{self.base_url}/api/simulations/run",
                json=simulation_data
            )
            
            if response.status_code == 200:
                run = response.json()
                self._log_test("API Simulation", True, f"API simulation started with ID: {run['id']}")
                return run
            else:
                self._log_test("API Simulation", False, f"Failed to start API simulation: {response.text}")
                return {}
        
        except Exception as e:
            self._log_test("API Simulation", False, f"Error: {str(e)}")
            return {}
    
    async def test_llm_simulation(self, asset_id: int) -> Dict[str, Any]:
        """Test LLM security simulation"""
        try:
            simulation_data = {
                "asset_id": asset_id,
                "surface": "llm",
                "intensity": "baseline"
            }
            
            response = await self.client.post(
                f"{self.base_url}/api/simulations/run",
                json=simulation_data
            )
            
            if response.status_code == 200:
                run = response.json()
                self._log_test("LLM Simulation", True, f"LLM simulation started with ID: {run['id']}")
                return run
            else:
                self._log_test("LLM Simulation", False, f"Failed to start LLM simulation: {response.text}")
                return {}
        
        except Exception as e:
            self._log_test("LLM Simulation", False, f"Error: {str(e)}")
            return {}
    
    async def test_attack_path_correlation(self, asset_id: int) -> bool:
        """Test attack path correlation"""
        try:
            response = await self.client.post(f"{self.base_url}/api/attack-paths/correlate/{asset_id}")
            if response.status_code == 200:
                self._log_test("Attack Path Correlation", True, "Attack path correlation started")
                
                # Wait for correlation to complete
                await asyncio.sleep(3)
                
                # Check attack paths
                response = await self.client.get(f"{self.base_url}/api/attack-paths/asset/{asset_id}")
                if response.status_code == 200:
                    data = response.json()
                    path_count = data.get("total", 0)
                    self._log_test("Attack Path Results", True, f"Found {path_count} attack paths")
                    return True
                else:
                    self._log_test("Attack Path Results", False, f"Failed to get attack paths: {response.text}")
                    return False
            else:
                self._log_test("Attack Path Correlation", False, f"Failed to start correlation: {response.text}")
                return False
        
        except Exception as e:
            self._log_test("Attack Path Correlation", False, f"Error: {str(e)}")
            return False
    
    async def test_mitigation_generation(self, finding_id: int) -> bool:
        """Test mitigation generation"""
        try:
            response = await self.client.post(f"{self.base_url}/api/mitigations/generate/{finding_id}")
            if response.status_code == 200:
                self._log_test("Mitigation Generation", True, "Mitigation generation started")
                
                # Wait for generation to complete
                await asyncio.sleep(2)
                
                # Check mitigation changes
                response = await self.client.get(f"{self.base_url}/api/mitigations/changes")
                if response.status_code == 200:
                    data = response.json()
                    change_count = data.get("total", 0)
                    self._log_test("Mitigation Results", True, f"Found {change_count} mitigation changes")
                    return True
                else:
                    self._log_test("Mitigation Results", False, f"Failed to get mitigations: {response.text}")
                    return False
            else:
                self._log_test("Mitigation Generation", False, f"Failed to start generation: {response.text}")
                return False
        
        except Exception as e:
            self._log_test("Mitigation Generation", False, f"Error: {str(e)}")
            return False
    
    async def test_dashboard_data(self) -> bool:
        """Test dashboard data endpoints"""
        try:
            # Test assets endpoint
            response = await self.client.get(f"{self.base_url}/api/assets")
            if response.status_code != 200:
                self._log_test("Dashboard Assets", False, f"Failed to get assets: {response.text}")
                return False
            
            # Test feed status
            response = await self.client.get(f"{self.base_url}/api/feeds/ingest/status")
            if response.status_code != 200:
                self._log_test("Dashboard Feed Status", False, f"Failed to get feed status: {response.text}")
                return False
            
            self._log_test("Dashboard Data", True, "Dashboard data endpoints working")
            return True
        
        except Exception as e:
            self._log_test("Dashboard Data", False, f"Error: {str(e)}")
            return False
    
    def _log_test(self, test_name: str, success: bool, message: str):
        """Log test result"""
        status = "✅ PASS" if success else "❌ FAIL"
        print(f"{status} {test_name}: {message}")
        self.test_results.append({
            "test": test_name,
            "success": success,
            "message": message,
            "timestamp": datetime.utcnow().isoformat()
        })
    
    def print_summary(self):
        """Print test summary"""
        total_tests = len(self.test_results)
        passed_tests = len([r for r in self.test_results if r["success"]])
        failed_tests = total_tests - passed_tests
        
        print("\n" + "="*60)
        print("MVP TEST SUMMARY")
        print("="*60)
        print(f"Total Tests: {total_tests}")
        print(f"Passed: {passed_tests}")
        print(f"Failed: {failed_tests}")
        print(f"Success Rate: {(passed_tests/total_tests)*100:.1f}%")
        
        if failed_tests > 0:
            print("\nFailed Tests:")
            for result in self.test_results:
                if not result["success"]:
                    print(f"  - {result['test']}: {result['message']}")
        
        print("\n" + "="*60)
    
    async def run_full_test_suite(self):
        """Run the complete MVP test suite"""
        print("Starting Aviva Viva MVP Test Suite")
        print("="*60)
        
        # Test 1: Health Check
        if not await self.test_health_check():
            print("Health check failed. Please ensure the backend is running.")
            return
        
        # Test 2: Threat Feed Ingestion
        await self.test_threat_feed_ingestion()
        
        # Test 3: Asset Registration
        asset = await self.test_asset_registration()
        if not asset:
            print("Asset registration failed. Cannot continue with other tests.")
            return
        
        asset_id = asset["id"]
        
        # Test 4: Consent Creation
        consent = await self.test_consent_creation(asset_id)
        if not consent:
            print("Consent creation failed. Cannot continue with simulation tests.")
            return
        
        # Test 5: Web Simulation
        web_run = await self.test_web_simulation(asset_id)
        
        # Test 6: API Simulation
        api_run = await self.test_api_simulation(asset_id)
        
        # Test 7: LLM Simulation
        llm_run = await self.test_llm_simulation(asset_id)
        
        # Test 8: Attack Path Correlation
        await self.test_attack_path_correlation(asset_id)
        
        # Test 9: Mitigation Generation (if we have findings)
        if web_run and web_run.get("findings"):
            # Use the first finding ID if available
            finding_id = 1  # This would be dynamic in a real scenario
            await self.test_mitigation_generation(finding_id)
        
        # Test 10: Dashboard Data
        await self.test_dashboard_data()
        
        # Print summary
        self.print_summary()


async def main():
    """Main test runner"""
    async with MVPTester() as tester:
        await tester.run_full_test_suite()


if __name__ == "__main__":
    asyncio.run(main())
