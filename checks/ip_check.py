"""
IP-based URL Detection
Checks if URL uses raw IP address instead of domain name
"""

import re
from urllib.parse import urlparse

def check_ip_based_url(url):
    """
    Check if URL uses IP address instead of domain name
    
    Args:
        url (str): URL to check
        
    Returns:
        dict: Result with risk level and message
    """
    try:
        parsed_url = urlparse(url)
        hostname = parsed_url.hostname
        
        if not hostname:
            return {
                'risk': 'SUSPICIOUS',
                'message': 'Unable to extract hostname'
            }
        
        # IPv4 pattern
        ipv4_pattern = r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
        
        # IPv6 pattern (simplified)
        ipv6_pattern = r'^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^\[(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\]$'
        
        if re.match(ipv4_pattern, hostname) or re.match(ipv6_pattern, hostname):
            return {
                'risk': 'DANGEROUS',
                'message': 'IP-based URL detected'
            }
        
        return {
            'risk': 'OK',
            'message': 'Domain-based URL'
        }
        
    except Exception as e:
        return {
            'risk': 'SUSPICIOUS',
            'message': f'Error parsing URL: {str(e)}'
        }