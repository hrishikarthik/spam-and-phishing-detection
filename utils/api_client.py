"""
IPQS API Client for Threat Intelligence Integration
Provides comprehensive URL and IP threat analysis
"""

import requests
import time
import json
import hashlib
from typing import Dict, Optional, Any
from datetime import datetime, timedelta
import logging

class IPQSClient:
    def __init__(self, api_key: str, base_url: str = "https://www.ipqualityscore.com/api"):
        """
        Initialize IPQS API client
        
        Args:
            api_key (str): IPQS API key
            base_url (str): Base URL for API endpoints
        """
        self.api_key = api_key
        self.base_url = base_url
        self.session = requests.Session()
        self.cache = {}
        self.cache_duration = 3600  # 1 hour cache
        self.rate_limit_delay = 1.0  # 1 second between requests
        self.last_request_time = 0
        
        # Setup logging
        logging.basicConfig(level=logging.INFO)
        self.logger = logging.getLogger(__name__)
        
        # Request headers
        self.session.headers.update({
            'User-Agent': 'PhishingDetectionSystem/1.0',
            'Accept': 'application/json'
        })
    
    def _rate_limit(self):
        """Implement rate limiting"""
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        
        if time_since_last < self.rate_limit_delay:
            sleep_time = self.rate_limit_delay - time_since_last
            time.sleep(sleep_time)
        
        self.last_request_time = time.time()
    
    def _get_cache_key(self, endpoint: str, params: Dict) -> str:
        """Generate cache key for request"""
        cache_data = f"{endpoint}:{json.dumps(params, sort_keys=True)}"
        return hashlib.md5(cache_data.encode()).hexdigest()
    
    def _get_cached_response(self, cache_key: str) -> Optional[Dict]:
        """Get cached response if available and not expired"""
        if cache_key in self.cache:
            cached_data = self.cache[cache_key]
            if datetime.now() < cached_data['expires']:
                return cached_data['data']
            else:
                del self.cache[cache_key]
        return None
    
    def _cache_response(self, cache_key: str, data: Dict):
        """Cache response with expiration"""
        self.cache[cache_key] = {
            'data': data,
            'expires': datetime.now() + timedelta(seconds=self.cache_duration)
        }
    
    def _make_request(self, endpoint: str, params: Dict) -> Dict:
        """
        Make API request with rate limiting and caching
        
        Args:
            endpoint (str): API endpoint
            params (Dict): Request parameters
            
        Returns:
            Dict: API response
        """
        # Add API key to parameters
        params['key'] = self.api_key
        
        # Check cache
        cache_key = self._get_cache_key(endpoint, params)
        cached_response = self._get_cached_response(cache_key)
        
        if cached_response:
            self.logger.info(f"Using cached response for {endpoint}")
            return cached_response
        
        # Rate limiting
        self._rate_limit()
        
        try:
            url = f"{self.base_url}/{endpoint}"
            response = self.session.get(url, params=params, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                
                # Cache successful response
                self._cache_response(cache_key, data)
                
                return data
            else:
                self.logger.error(f"API request failed: {response.status_code} - {response.text}")
                return self._create_error_response(f"HTTP {response.status_code}")
                
        except requests.exceptions.Timeout:
            self.logger.error("API request timed out")
            return self._create_error_response("Request timeout")
        except requests.exceptions.RequestException as e:
            self.logger.error(f"API request failed: {e}")
            return self._create_error_response("Request failed")
        except json.JSONDecodeError:
            self.logger.error("Invalid JSON response from API")
            return self._create_error_response("Invalid response format")
    
    def _create_error_response(self, error_message: str) -> Dict:
        """Create standardized error response"""
        return {
            'success': False,
            'error': error_message,
            'risk_score': 0,
            'category': 'unknown',
            'threat_type': 'unknown'
        }
    
    def check_url(self, url: str, additional_params: Dict = None) -> Dict:
        """
        Check URL for threats using IPQS API
        
        Args:
            url (str): URL to check
            additional_params (Dict): Additional parameters for the API
            
        Returns:
            Dict: Threat analysis results
        """
        params = {
            'url': url,
            'format': 'json'
        }
        
        if additional_params:
            params.update(additional_params)
        
        response = self._make_request('json/url', params)
        
        return self._parse_url_response(response)
    
    def check_ip(self, ip_address: str, additional_params: Dict = None) -> Dict:
        """
        Check IP address for threats using IPQS API
        
        Args:
            ip_address (str): IP address to check
            additional_params (Dict): Additional parameters for the API
            
        Returns:
            Dict: Threat analysis results
        """
        params = {
            'ip': ip_address,
            'format': 'json'
        }
        
        if additional_params:
            params.update(additional_params)
        
        response = self._make_request('json/ip', params)
        
        return self._parse_ip_response(response)
    
    def check_email(self, email: str, additional_params: Dict = None) -> Dict:
        """
        Check email address for threats using IPQS API
        
        Args:
            email (str): Email address to check
            additional_params (Dict): Additional parameters for the API
            
        Returns:
            Dict: Threat analysis results
        """
        params = {
            'email': email,
            'format': 'json'
        }
        
        if additional_params:
            params.update(additional_params)
        
        response = self._make_request('json/email', params)
        
        return self._parse_email_response(response)
    
    def _parse_url_response(self, response: Dict) -> Dict:
        """Parse URL check response"""
        if not response.get('success', False):
            return self._create_error_response(response.get('message', 'Unknown error'))
        
        # Extract threat information
        risk_score = response.get('risk_score', 0)
        
        # Determine threat category
        category = 'safe'
        if risk_score >= 80:
            category = 'high'
        elif risk_score >= 50:
            category = 'medium'
        elif risk_score >= 20:
            category = 'low'
        
        # Determine threat type
        threat_type = 'unknown'
        if response.get('phishing', False):
            threat_type = 'phishing'
        elif response.get('malware', False):
            threat_type = 'malware'
        elif response.get('spam', False):
            threat_type = 'spam'
        elif response.get('suspicious', False):
            threat_type = 'suspicious'
        
        return {
            'success': True,
            'risk_score': risk_score,
            'category': category,
            'threat_type': threat_type,
            'phishing': response.get('phishing', False),
            'malware': response.get('malware', False),
            'spam': response.get('spam', False),
            'suspicious': response.get('suspicious', False),
            'adult': response.get('adult', False),
            'nsfw': response.get('nsfw', False),
            'domain_age': response.get('domain_age', {}),
            'server': response.get('server', ''),
            'content_type': response.get('content_type', ''),
            'status_code': response.get('status_code', 0),
            'page_size': response.get('page_size', 0),
            'domain_rank': response.get('domain_rank', 0),
            'dns_valid': response.get('dns_valid', False),
            'parking': response.get('parking', False),
            'spamming': response.get('spamming', False),
            'malware': response.get('malware', False),
            'phishing': response.get('phishing', False),
            'suspicious': response.get('suspicious', False),
            'adult': response.get('adult', False),
            'nsfw': response.get('nsfw', False),
            'raw_data': response
        }
    
    def _parse_ip_response(self, response: Dict) -> Dict:
        """Parse IP check response"""
        if not response.get('success', False):
            return self._create_error_response(response.get('message', 'Unknown error'))
        
        # Extract threat information
        risk_score = response.get('risk_score', 0)
        
        # Determine threat category
        category = 'safe'
        if risk_score >= 80:
            category = 'high'
        elif risk_score >= 50:
            category = 'medium'
        elif risk_score >= 20:
            category = 'low'
        
        # Determine threat type
        threat_type = 'unknown'
        if response.get('proxy', False):
            threat_type = 'proxy'
        elif response.get('vpn', False):
            threat_type = 'vpn'
        elif response.get('tor', False):
            threat_type = 'tor'
        elif response.get('bot', False):
            threat_type = 'bot'
        
        return {
            'success': True,
            'risk_score': risk_score,
            'category': category,
            'threat_type': threat_type,
            'proxy': response.get('proxy', False),
            'vpn': response.get('vpn', False),
            'tor': response.get('tor', False),
            'bot': response.get('bot', False),
            'country': response.get('country', ''),
            'region': response.get('region', ''),
            'city': response.get('city', ''),
            'isp': response.get('ISP', ''),
            'organization': response.get('organization', ''),
            'latitude': response.get('latitude', 0),
            'longitude': response.get('longitude', 0),
            'timezone': response.get('timezone', ''),
            'raw_data': response
        }
    
    def _parse_email_response(self, response: Dict) -> Dict:
        """Parse email check response"""
        if not response.get('success', False):
            return self._create_error_response(response.get('message', 'Unknown error'))
        
        # Extract threat information
        risk_score = response.get('risk_score', 0)
        
        # Determine threat category
        category = 'safe'
        if risk_score >= 80:
            category = 'high'
        elif risk_score >= 50:
            category = 'medium'
        elif risk_score >= 20:
            category = 'low'
        
        # Determine threat type
        threat_type = 'unknown'
        if response.get('disposable', False):
            threat_type = 'disposable'
        elif response.get('spam', False):
            threat_type = 'spam'
        elif response.get('suspicious', False):
            threat_type = 'suspicious'
        
        return {
            'success': True,
            'risk_score': risk_score,
            'category': category,
            'threat_type': threat_type,
            'disposable': response.get('disposable', False),
            'spam': response.get('spam', False),
            'suspicious': response.get('suspicious', False),
            'valid': response.get('valid', False),
            'smtp_score': response.get('smtp_score', 0),
            'overall_score': response.get('overall_score', 0),
            'domain': response.get('domain', ''),
            'mx_record': response.get('mx_record', False),
            'catch_all': response.get('catch_all', False),
            'deliverability': response.get('deliverability', ''),
            'raw_data': response
        }
    
    def get_quota_info(self) -> Dict:
        """
        Get API quota information
        
        Returns:
            Dict: Quota information
        """
        params = {
            'format': 'json'
        }
        
        response = self._make_request('json/quota', params)
        
        if response.get('success', False):
            return {
                'success': True,
                'requests_remaining': response.get('requests_remaining', 0),
                'daily_requests': response.get('daily_requests', 0),
                'monthly_requests': response.get('monthly_requests', 0),
                'quota_reset': response.get('quota_reset', ''),
                'raw_data': response
            }
        else:
            return self._create_error_response(response.get('message', 'Failed to get quota info'))
    
    def clear_cache(self):
        """Clear all cached responses"""
        self.cache.clear()
        self.logger.info("Cache cleared")
    
    def get_cache_stats(self) -> Dict:
        """Get cache statistics"""
        return {
            'cache_size': len(self.cache),
            'cache_duration': self.cache_duration,
            'cached_keys': list(self.cache.keys())
        }
    
    def set_cache_duration(self, duration: int):
        """
        Set cache duration in seconds
        
        Args:
            duration (int): Cache duration in seconds
        """
        self.cache_duration = duration
        self.logger.info(f"Cache duration set to {duration} seconds")
    
    def set_rate_limit_delay(self, delay: float):
        """
        Set rate limit delay between requests
        
        Args:
            delay (float): Delay in seconds
        """
        self.rate_limit_delay = delay
        self.logger.info(f"Rate limit delay set to {delay} seconds")


# Example usage
if __name__ == "__main__":
    # Initialize client (replace with your API key)
    api_key = "your_ipqs_api_key_here"
    client = IPQSClient(api_key)
    
    # Test URL check
    test_url = "https://example.com"
    result = client.check_url(test_url)
    print(f"URL Check Result: {result}")
    
    # Test IP check
    test_ip = "8.8.8.8"
    result = client.check_ip(test_ip)
    print(f"IP Check Result: {result}")
    
    # Test email check
    test_email = "test@example.com"
    result = client.check_email(test_email)
    print(f"Email Check Result: {result}")
    
    # Get quota info
    quota = client.get_quota_info()
    print(f"Quota Info: {quota}") 