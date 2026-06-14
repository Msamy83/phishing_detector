#!/usr/bin/env python3
"""
Phishing Detection System - Main Entry Point
CLI tool to analyze URLs for phishing indicators
"""

import argparse
import sys
from urllib.parse import urlparse
from colorama import init, Fore, Style
from checks.ip_check import check_ip_based_url
from checks.length_check import check_url_length
from checks.https_check import check_https
from checks.shortener_check import check_url_shortener
from checks.blacklist_check import check_blacklist
from checks.domain_check import check_suspicious_domain

# Initialize colorama for cross-platform colored output
init(autoreset=True)

def print_result(check_name, status, risk_level):
    """Print formatted check result with colors"""
    if risk_level == "OK":
        icon = f"{Fore.GREEN}[✓]"
        status_color = f"{Fore.GREEN}{status}"
    elif risk_level == "SUSPICIOUS":
        icon = f"{Fore.YELLOW}[!]"
        status_color = f"{Fore.YELLOW}{status}"
    else:  # DANGEROUS
        icon = f"{Fore.RED}[!]"
        status_color = f"{Fore.RED}{status}"
    
    print(f"{icon} {check_name:<30} → {status_color}")

def calculate_final_verdict(results):
    """Calculate final verdict based on individual check results"""
    dangerous_count = sum(1 for result in results if result['risk'] == 'DANGEROUS')
    suspicious_count = sum(1 for result in results if result['risk'] == 'SUSPICIOUS')
    
    if dangerous_count > 0:
        return "DANGEROUS"
    elif suspicious_count >= 2:
        return "DANGEROUS"
    elif suspicious_count > 0:
        return "SUSPICIOUS"
    else:
        return "SAFE"

def analyze_url(url):
    """Main analysis function that runs all checks"""
    print(f"\n{Fore.CYAN}Analyzing URL: {Style.BRIGHT}{url}")
    print("=" * 60)
    
    results = []
    
    # Run all checks
    checks = [
        ("IP-based URL check", check_ip_based_url),
        ("URL length check", check_url_length),
        ("HTTPS check", check_https),
        ("URL shortener check", check_url_shortener),
        ("Blacklist check", check_blacklist),
        ("Suspicious domain check", check_suspicious_domain)
    ]
    
    for check_name, check_function in checks:
        try:
            result = check_function(url)
            results.append(result)
            print_result(check_name, result['message'], result['risk'])
        except Exception as e:
            print_result(check_name, f"Error: {str(e)}", "SUSPICIOUS")
            results.append({'risk': 'SUSPICIOUS', 'message': f'Error: {str(e)}'})
    
    # Calculate and display final verdict
    final_verdict = calculate_final_verdict(results)
    print("\n" + "=" * 60)
    
    if final_verdict == "SAFE":
        verdict_color = f"{Fore.GREEN}{Style.BRIGHT}"
    elif final_verdict == "SUSPICIOUS":
        verdict_color = f"{Fore.YELLOW}{Style.BRIGHT}"
    else:
        verdict_color = f"{Fore.RED}{Style.BRIGHT}"
    
    print(f"Final Verdict: {verdict_color}{final_verdict}")
    return final_verdict

def validate_url(url):
    """Validate if the input is a properly formatted URL"""
    try:
        parsed = urlparse(url)
        if not parsed.scheme or not parsed.netloc:
            return False
        return True
    except Exception:
        return False

def main():
    parser = argparse.ArgumentParser(
        description="Phishing Detection System - Analyze URLs for phishing indicators",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --url https://google.com
  python main.py --url http://192.168.1.1/login
  python main.py --url https://paypa1-login.com
        """
    )
    
    parser.add_argument(
        '--url', 
        required=True, 
        help='URL to analyze for phishing indicators'
    )
    
    args = parser.parse_args()
    
    # Validate URL format
    if not validate_url(args.url):
        print(f"{Fore.RED}Error: Invalid URL format. Please provide a valid URL.")
        print("Example: https://example.com")
        sys.exit(1)
    
    try:
        # Analyze the URL
        verdict = analyze_url(args.url)
        
        # Exit with appropriate code
        if verdict == "DANGEROUS":
            sys.exit(2)
        elif verdict == "SUSPICIOUS":
            sys.exit(1)
        else:
            sys.exit(0)
            
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}Analysis interrupted by user.")
        sys.exit(130)
    except Exception as e:
        print(f"{Fore.RED}Unexpected error: {str(e)}")
        sys.exit(1)

if __name__ == "__main__":
    main()