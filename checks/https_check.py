"""
HTTPS Check
Verifies if URL uses HTTPS protocol
"""

from urllib.parse import urlparse

def check_https(url):
    """
    Check if URL uses HTTPS protocol
    
    Args:
        url (str): URL to check
        
    Returns:
        dict: Result with risk level and message
    """
    try:
        parsed_url = urlparse(url)
        scheme = parsed_url.scheme.lower()
        
        if scheme == 'https':
            return {
                'risk': 'OK',
                'message': 'HTTPS protocol detected'
            }
        elif scheme == 'http':
            return {
                'risk': 'SUSPICIOUS',
                'message': 'HTTP (non-secure) protocol'
            }
        else:
            return {
                'risk': 'SUSPICIOUS',
                'message': f'Unknown protocol: {scheme}'
            }
            
    except Exception as e:
        return {
            'risk': 'SUSPICIOUS',
            'message': f'Error checking protocol: {str(e)}'
        }