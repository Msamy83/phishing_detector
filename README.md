# Phishing Detection System

A Python CLI tool that analyzes URLs for common phishing indicators and provides risk assessments.

## Features

- **IP-based URL Detection**: Flags URLs using raw IP addresses
- **URL Length Analysis**: Detects suspiciously long URLs
- **HTTPS Check**: Verifies secure protocol usage
- **URL Shortener Detection**: Identifies known shortening services
- **Blacklist Matching**: Checks against known phishing domains
- **Domain Spoofing Detection**: Detects lookalike and suspicious domains
- **Color-coded Output**: Easy-to-read results with risk levels

## Installation

1. Clone or download the repository
2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

```bash
python main.py --url <URL_TO_ANALYZE>
```

### Examples

```bash
# Analyze a legitimate URL
python main.py --url https://google.com

# Check a suspicious URL
python main.py --url http://192.168.1.1/login

# Test with a fake domain
python main.py --url https://paypa1.com
```

## Output

The tool provides detailed check results and a final verdict:

```
Analyzing URL: http://192.168.1.1/login
============================================================
[!] IP-based URL check              → IP-based URL detected
[✓] URL length check                → Normal URL length (28 chars)
[!] HTTPS check                     → HTTP (non-secure) protocol
[✓] URL shortener check             → No URL shortener detected
[✓] Blacklist check                 → Domain not found in blacklist
[✓] Suspicious domain check         → No suspicious domain patterns detected

============================================================
Final Verdict: DANGEROUS
```

## Risk Levels

- **SAFE** (Green): No significant threats detected
- **SUSPICIOUS** (Yellow): Some concerning indicators found
- **DANGEROUS** (Red): High-risk phishing indicators detected

## Exit Codes

- `0`: Safe URL
- `1`: Suspicious URL
- `2`: Dangerous URL

## Customization

### Adding Domains to Blacklist

Edit `data/blacklist.txt` to add known phishing domains:

```
# Add new phishing domains
malicious-site.com
fake-bank.org
```

### Extending Checks

Add new detection modules in the `checks/` directory following the existing pattern.

## Project Structure

```
phishing-detection-system/
├── main.py                  # Main CLI entry point
├── requirements.txt         # Python dependencies
├── README.md               # Documentation
├── checks/                 # Detection modules
│   ├── __init__.py
│   ├── ip_check.py         # IP-based URL detection
│   ├── length_check.py     # URL length analysis
│   ├── https_check.py      # HTTPS protocol check
│   ├── shortener_check.py  # URL shortener detection
│   ├── blacklist_check.py  # Blacklist matching
│   └── domain_check.py     # Domain spoofing detection
└── data/
    └── blacklist.txt       # Known phishing domains
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Add your improvements
4. Test thoroughly
5. Submit a pull request

## License

This project is released under the MIT License.

## Disclaimer

This tool is for educational and security research purposes. It provides basic phishing detection based on common patterns and should not be the sole security measure for protection against phishing attacks.