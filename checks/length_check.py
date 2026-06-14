"""
URL Length Check
Checks if URL length exceeds normal limits
"""

def check_url_length(url):
    """
    Check if URL length is suspiciously long
    
    Args:
        url (str): URL to check
        
    Returns:
        dict: Result with risk level and message
    """
    try:
        url_length = len(url)
        
        # Thresholds based on common patterns
        if url_length > 150:
            return {
                'risk': 'DANGEROUS',
                'message': f'Very long URL ({url_length} chars)'
            }
        elif url_length > 75:
            return {
                'risk': 'SUSPICIOUS',
                'message': f'Long URL ({url_length} chars)'
            }
        else:
            return {
                'risk': 'OK',
                'message': f'Normal URL length ({url_length} chars)'
            }
            
    except Exception as e:
        return {
            'risk': 'SUSPICIOUS',
            'message': f'Error checking URL length: {str(e)}'
        }