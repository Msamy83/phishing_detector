"""
Suspicious Domain Detection
Checks for common domain spoofing techniques and suspicious patterns
"""

import re
from urllib.parse import urlparse

def check_suspicious_domain(url):
    """
    Check for suspicious domain patterns and spoofing attempts
    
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
        
        hostname_lower = hostname.lower()
        
        # Common legitimate domains that are often spoofed
        legitimate_domains = {
            'google.com', 'facebook.com', 'paypal.com', 'amazon.com',
            'microsoft.com', 'apple.com', 'netflix.com', 'instagram.com',
            'twitter.com', 'linkedin.com', 'ebay.com', 'yahoo.com',
            'github.com', 'stackoverflow.com', 'reddit.com', 'wikipedia.org'
        }
        
        # Check for exact matches with legitimate domains
        for domain in legitimate_domains:
            if hostname_lower == domain:
                return {
                    'risk': 'OK',
                    'message': f'Legitimate domain: {hostname}'
                }
        
        # Suspicious patterns
        suspicious_patterns = []
        
        # 1. Multiple consecutive hyphens
        if '--' in hostname_lower:
            suspicious_patterns.append('multiple consecutive hyphens')
        
        # 2. Numbers mixed with letters in suspicious ways
        if re.search(r'[0-9]+[a-z]+[0-9]+|[a-z]+[0-9]+[a-z]+', hostname_lower):
            suspicious_patterns.append('suspicious number-letter mixing')
        
        # 3. Homograph attacks (similar-looking characters)
        homograph_chars = ['0', '1', 'l', 'i', 'o']
        for char in homograph_chars:
            if char in hostname_lower and any(similar in hostname_lower for similar in homograph_chars if similar != char):
                suspicious_patterns.append('potential homograph attack')
                break
        
        # 4. Very long subdomain chains
        if len(hostname_lower.split('.')) > 4:
            suspicious_patterns.append('excessive subdomain nesting')
        
        # 5. Check for lookalike domains
        for legitimate in legitimate_domains:
            # Simple character substitution detection
            if is_lookalike_domain(hostname_lower, legitimate):
                suspicious_patterns.append(f'lookalike of {legitimate}')
        
        # 6. Suspicious TLDs commonly used in phishing
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download']
        for tld in suspicious_tlds:
            if hostname_lower.endswith(tld):
                suspicious_patterns.append(f'suspicious TLD: {tld}')
        
        if suspicious_patterns:
            return {
                'risk': 'SUSPICIOUS',
                'message': f'Suspicious patterns: {", ".join(suspicious_patterns)}'
            }
        
        return {
            'risk': 'OK',
            'message': 'No suspicious domain patterns detected'
        }
        
    except Exception as e:
        return {
            'risk': 'SUSPICIOUS',
            'message': f'Error analyzing domain: {str(e)}'
        }

def is_lookalike_domain(hostname, legitimate):
    """
    Check if hostname is a lookalike of a legitimate domain
    
    Args:
        hostname (str): Domain to check
        legitimate (str): Legitimate domain to compare against
        
    Returns:
        bool: True if hostname appears to be a lookalike
    """
    # Remove TLD for comparison
    hostname_base = hostname.split('.')[0] if '.' in hostname else hostname
    legitimate_base = legitimate.split('.')[0] if '.' in legitimate else legitimate
    
    # Skip if they're the same
    if hostname_base == legitimate_base:
        return False
    
    # Character substitution map
    substitutions = {
        'a': ['@', '4'],
        'e': ['3'],
        'i': ['1', 'l', '!'],
        'o': ['0'],
        's': ['5', '$'],
        't': ['7'],
        'g': ['9', 'q'],
        'l': ['1', 'i']
    }
    
    # Check for simple character substitutions
    for original_char, substitutes in substitutions.items():
        for substitute in substitutes:
            if original_char in legitimate_base and substitute in hostname_base:
                # Create a test string with substitution
                test_string = legitimate_base.replace(original_char, substitute)
                if test_string == hostname_base:
                    return True
    
    # Check for character insertion/deletion (Levenshtein distance = 1)
    return levenshtein_distance(hostname_base, legitimate_base) == 1

def levenshtein_distance(s1, s2):
    """Calculate Levenshtein distance between two strings"""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    
    if len(s2) == 0:
        return len(s1)
    
    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    
    return previous_row[-1]