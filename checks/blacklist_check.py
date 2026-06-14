"""
Blacklist Check
Checks URL against local blacklist of known phishing domains
"""

import os
from urllib.parse import urlparse

def load_blacklist():
    """Load blacklist from data/blacklist.txt file"""
    blacklist_file = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data', 'blacklist.txt')
    blacklist = set()
    
    try:
        if os.path.exists(blacklist_file):
            with open(blacklist_file, 'r', encoding='utf-8') as f:
                for line in f:
                    domain = line.strip().lower()
                    if domain and not domain.startswith('#'):
                        blacklist.add(domain)
    except Exception:
        # If blacklist file doesn't exist or can't be read, return empty set
        pass
    
    return blacklist

def check_blacklist(url):
    """
    Check if URL domain is in the blacklist
    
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
        
        blacklist = load_blacklist()
        hostname_lower = hostname.lower()
        
        # Check exact match
        if hostname_lower in blacklist:
            return {
                'risk': 'DANGEROUS',
                'message': f'Domain found in blacklist: {hostname}'
            }
        
        # Check if any parent domain is blacklisted
        domain_parts = hostname_lower.split('.')
        for i in range(len(domain_parts)):
            parent_domain = '.'.join(domain_parts[i:])
            if parent_domain in blacklist:
                return {
                    'risk': 'DANGEROUS',
                    'message': f'Parent domain found in blacklist: {parent_domain}'
                }
        
        return {
            'risk': 'OK',
            'message': 'Domain not found in blacklist'
        }
        
    except Exception as e:
        return {
            'risk': 'SUSPICIOUS',
            'message': f'Error checking blacklist: {str(e)}'
        }