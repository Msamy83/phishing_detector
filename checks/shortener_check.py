"""
URL Shortener Detection
Checks if URL uses known URL shortening services
"""

from urllib.parse import urlparse

def check_url_shortener(url):
    """
    Check if URL uses known shortening services
    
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
        
        # Common URL shortening services
        shorteners = {
            'bit.ly', 'tinyurl.com', 'short.link', 'ow.ly', 't.co',
            'goo.gl', 'is.gd', 'buff.ly', 'adf.ly', 'bl.ink',
            'lnkd.in', 'q.gs', 'ur.ly', 'cutt.ly', 'rebrand.ly',
            'clickmeter.com', 'hyperurl.co', 'tiny.cc', 'url.ie',
            'x.co', 'prettylinkpro.com', 'scrnch.me', 'filoops.info',
            'virl.com', 'PrettyLink.com', '1url.com', '2tu.us',
            'lnk.gd', 'db.tt', 'qr.ae', 'adf.ly', 'goo.gl',
            'bitly.com', 'cur.lv', 'tinycc.com', 'ity.im',
            'q.gs', 'po.st', 'bc.vc', 'twitthis.com', 'u.to',
            'j.mp', 'buzurl.com', 'cutt.us', 'u.bb', 'yourls.org',
            'shorturl.com', 'prettylinkpro.com', 'redirx.com'
        }
        
        hostname_lower = hostname.lower()
        
        # Check for exact matches
        if hostname_lower in shorteners:
            return {
                'risk': 'SUSPICIOUS',
                'message': f'URL shortener detected: {hostname}'
            }
        
        # Check for subdomain matches
        for shortener in shorteners:
            if hostname_lower.endswith('.' + shortener):
                return {
                    'risk': 'SUSPICIOUS',
                    'message': f'URL shortener detected: {hostname}'
                }
        
        return {
            'risk': 'OK',
            'message': 'No URL shortener detected'
        }
        
    except Exception as e:
        return {
            'risk': 'SUSPICIOUS',
            'message': f'Error checking shorteners: {str(e)}'
        }