from flask import Flask, request, jsonify
import re
import socket
import urllib
import requests
import numpy as np
import joblib
from bs4 import BeautifulSoup
import whois
import ssl
import datetime
from concurrent.futures import ThreadPoolExecutor
from flask_cors import CORS

app = Flask(__name__)
CORS(app) 
model = joblib.load(r"C:\Users\prasa\OneDrive\Desktop\AI Based Phishing Detection and Vulnerability Analyzer\backend\phishing_detector.pkl")


# --- Utility Functions ---
def has_ip(url):
    return 1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0

def has_at_symbol(url):
    return 1 if '@' in url else 0

def url_length(url):
    return len(url)

def domain_age(domain_name):
    try:
        info = whois.whois(domain_name)
        creation_date = info.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]  # sometimes whois returns list
        if creation_date:
            age = (datetime.datetime.now() - creation_date).days
            return age if age >= 0 else -1
        else:
            return -1
    except:
        return -1


def count_dots(url):
    return url.count('.')

def extract_domain(url):
    try:
        return urllib.parse.urlparse(url).netloc
    except:
        return ''

def get_features(url):
    domain_name = extract_domain(url)
    return [
        has_ip(url),
        has_at_symbol(url),
        url_length(url),
        count_dots(url),
        domain_age(domain_name)
    ]

def get_website_info(url):
    try:
        response = requests.get(url, timeout=5)
        soup = BeautifulSoup(response.text, 'html.parser')
        title = soup.title.string.strip() if soup.title else 'No Title'
        server = response.headers.get('Server', 'Unknown')
        return {'Title': title, 'Server': server, 'Status Code': response.status_code}
    except Exception as e:
        return {'Error': str(e)}

def detect_technologies(url):
    try:
        response = requests.get(url, timeout=5)
        headers = response.headers
        body = response.text.lower()
        server = headers.get('Server', 'Unknown')

        framework = 'Unknown'
        cms = 'Unknown'
        powered_by = headers.get('X-Powered-By', 'Unknown')

        if 'flask' in body:
            framework = 'Flask'
        elif 'django' in body or 'csrftoken' in response.cookies:
            framework = 'Django'
        elif 'laravel' in body:
            framework = 'Laravel'
        elif 'rails' in body:
            framework = 'Ruby on Rails'

        if 'wp-content' in body:
            cms = 'WordPress'
        elif 'joomla' in body:
            cms = 'Joomla'
        elif 'drupal' in body:
            cms = 'Drupal'

        return {
            'X-Powered-By': powered_by,
            'Server': server,
            'Framework': framework,
            'CMS': cms
        }
    except Exception as e:
        return {'Error': str(e)}

def scan_headers_and_config(url):
    findings = []
    try:
        response = requests.get(url, timeout=5)
        headers = response.headers

        required_headers = [
            'X-Frame-Options',
            'X-XSS-Protection',
            'Content-Security-Policy',
            'Strict-Transport-Security',
            'Referrer-Policy',
            'Permissions-Policy'
        ]
        for header in required_headers:
            if header not in headers:
                findings.append(f"Missing {header} header")

        if 'Index of /' in response.text:
            findings.append("Directory listing is enabled")

        return findings if findings else ['No misconfigurations found']
    except Exception as e:
        return [str(e)]

def scan_ports(domain):
    open_ports = []
    ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 8080]

    def check_port(port):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1)
                if s.connect_ex((domain, port)) == 0:
                    open_ports.append(port)
        except:
            pass

    with ThreadPoolExecutor(max_workers=10) as executor:
        executor.map(check_port, ports)

    return open_ports if open_ports else ['No open common ports found']

def get_domain_info(domain):
    try:
        info = whois.whois(domain)
        return {
            'Registrar': info.registrar,
            'Creation Date': str(info.creation_date),
            'Expiration Date': str(info.expiration_date),
            'Name Servers': info.name_servers
        }
    except Exception as e:
        return {'Error': str(e)}

def check_ssl(domain):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443)) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                expiry = datetime.datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y GMT')
                days = (expiry - datetime.datetime.utcnow()).days
                return {'SSL Expiry Date': str(expiry), 'Days Remaining': days}
    except Exception as e:
        return {'Error': str(e)}

def find_subdomains(domain):
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        r = requests.get(url, timeout=10)
        data = r.json()
        subdomains = set(entry['name_value'] for entry in data)
        return list(subdomains)
    except Exception as e:
        return [f"Error: {e}"]

def check_owasp_top10(url):
    findings = []
    try:
        response = requests.get(url, timeout=5)
        headers = response.headers
        body = response.text.lower()

        if 'admin' in url and response.status_code == 200:
            findings.append("A01: Admin page accessible without auth (potential BAC)")

        if not url.startswith('https'):
            findings.append("A02: No HTTPS used")
        if 'Strict-Transport-Security' not in headers:
            findings.append("A02: HSTS header missing")

        if "<script>alert(" in body:
            findings.append("A03: Possible Reflected XSS")

        if 'debug' in body or 'traceback' in body:
            findings.append("A04: Debug information exposed")

        for h in ['X-Frame-Options', 'X-XSS-Protection', 'Content-Security-Policy']:
            if h not in headers:
                findings.append(f"A05: Missing {h}")

        if 'jquery-1.' in body:
            findings.append("A06: Outdated jQuery library detected")

        if 'remember me' in body and 'token' not in headers:
            findings.append("A07: Potential session management issue")

        if 'cdn' in body and 'integrity=' not in body:
            findings.append("A08: No subresource integrity on scripts")

        if re.search(r'127\.0\.0\.1|localhost|192\.168', body):
            findings.append("A10: Possible SSRF detected (internal IP in response)")

        return findings if findings else ["No OWASP Top 10 issues found (passive)"]
    except Exception as e:
        return [f"Error: {str(e)}"]

def suggest_attacks(findings):
    suggestions = []
    for finding in findings:
        if "XSS" in finding:
            suggestions.append("Possible XSS payload: <script>alert('XSS')</script>")
        elif "HSTS" in finding or "HTTPS" in finding:
            suggestions.append("Man-in-the-middle attack possible on unencrypted connections")
        elif "SSRF" in finding:
            suggestions.append("Try accessing internal IPs or AWS metadata endpoints")
        elif "jQuery" in finding:
            suggestions.append("Known CVEs in jQuery 1.x, try jQuery-specific exploits")
        elif "admin page" in finding:
            suggestions.append("Try default credentials or directory traversal")
    return suggestions if suggestions else ["No attack suggestions"]

# --- Unified Analysis Route ---
@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json()
    url = data.get("url")
    domain = extract_domain(url)

    phishing_features = np.array(get_features(url)).reshape(1, -1)
    prediction = model.predict(phishing_features)[0]
    phishing_result = 'Phishing' if prediction == 1 else 'Legitimate'

    results = {
        'phishing_result': phishing_result,
        'basic_info': get_website_info(url),
        'technologies': detect_technologies(url),
        'headers_and_config': scan_headers_and_config(url),
        'open_ports': scan_ports(domain),
        'whois': get_domain_info(domain),
        'ssl_info': check_ssl(domain),
        'subdomains': find_subdomains(domain),
        'owasp_top10': check_owasp_top10(url)
    }

    results['suggested_attacks'] = suggest_attacks(results['owasp_top10'])

    return jsonify(results)

if __name__ == "__main__":
    app.run(debug=True, host='0.0.0.0', port=5000)
