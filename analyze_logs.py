import os
import duckdb
from dotenv import load_dotenv

# Try to load environment variables from .env
load_dotenv()

# ANSI Color Codes for Premium Console Look
BLUE = "\033[94m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

MOCK_REPORTS = {
    "192.168.1.150": f"""
{RED}{BOLD}=== SECURITY ANALYSIS REPORT: MOCK LLM ASSESSMENT ==={RESET}
{BOLD}Attack Classification:{RESET} Brute Force Authentication & Account Takeover (ATO)

{BOLD}Attacker Profile:{RESET}
- {BOLD}IP Address:{RESET} 192.168.1.150 (Internal/Local NAT subnet)
- {BOLD}User Agent:{RESET} Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0
- {BOLD}Target Endpoint:{RESET} `/api/v1/login` (POST method)

{BOLD}Chronological Walkthrough:{RESET}
1. Starting at {BOLD}2026-06-18 03:15:00{RESET}, the attacker initiated a high-frequency authentication brute-force attempt, generating 45 failed login requests (HTTP 401 Unauthorized) in a span of ~90 seconds (average rate: 1 request every 2 seconds).
2. At {BOLD}03:16:32{RESET}, the attacker received an HTTP 200 OK status code on `/api/v1/login`, indicating a successful login (credential guess succeeded or correct password found).
3. At {BOLD}03:16:35{RESET}, the attacker immediately leveraged the active session to access `/api/v1/admin/settings` (HTTP 200 OK), indicating an administrative account was compromised.

{BOLD}Impact & Recommendations:{RESET}
- {RED}{BOLD}Severity: CRITICAL.{RESET} An administrator account has been successfully compromised via brute force.
- {BOLD}Immediate Actions:{RESET}
  1. Revoke all active sessions for the compromised user account.
  2. Force a password reset for the admin account.
  3. Temporarily block/restrict IP `192.168.1.150` pending incident investigation.
- {BOLD}Long-term Mitigation:{RESET}
  1. Implement Multi-Factor Authentication (MFA) on all administrative endpoints.
  2. Implement Rate Limiting and account lockout policies (e.g., lock accounts after 5 consecutive failed attempts).
  3. Deploy web-app brute-force protection (e.g., Fail2ban or Cloudflare rate limiting).
""",
    "198.51.100.42": f"""
{RED}{BOLD}=== SECURITY ANALYSIS REPORT: MOCK LLM ASSESSMENT ==={RESET}
{BOLD}Attack Classification:{RESET} Web Application Vulnerability Scan / SQL Injection (SQLi) and Directory Traversal

{BOLD}Attacker Profile:{RESET}
- {BOLD}IP Address:{RESET} 198.51.100.42
- {BOLD}User Agent:{RESET} `sqlmap/1.7.12#stable` (Automated SQL injection tool)
- {BOLD}Target Endpoints:{RESET} `/products/detail`, `/admin/config.php`, and directory traversal paths like `/../../../../etc/passwd`

{BOLD}Chronological Walkthrough:{RESET}
1. The attacker began scanning at {BOLD}10:42:00{RESET} using `sqlmap`.
2. The logs indicate multiple requests containing SQL payloads (e.g., `' OR '1'='1`, `UNION SELECT`, `DROP TABLE`).
3. The server responded with HTTP 500 Internal Server Errors, suggesting the SQL payloads caused exception failures in the backend database layer.
4. The attacker also attempted directory traversal (`/etc/passwd`), which was blocked with HTTP 400 Bad Request, and admin configuration discovery (`/admin/config.php`) which returned HTTP 404.

{BOLD}Impact & Recommendations:{RESET}
- {YELLOW}{BOLD}Severity: MEDIUM-HIGH.{RESET} Although there is no evidence of a successful database dump, the presence of HTTP 500 errors suggests SQL errors are occurring, meaning the application may be vulnerable to SQL injection.
- {BOLD}Immediate Actions:{RESET}
  1. Block IP `198.51.100.42` at the firewall/WAF.
  2. Audit the code logic on the `/products/detail` endpoint (specifically the `id` query parameter).
- {BOLD}Long-term Mitigation:{RESET}
  1. Ensure parameter validation and use Parameterized Queries (Prepared Statements) for all SQL database access. Never concatenate user input directly.
  2. Disable detailed backend error messages in production (replace HTTP 500 debug pages with generic error screens).
  3. Implement a Web Application Firewall (WAF) to detect and block SQL injection and directory traversal signatures.
""",
    "203.0.113.88": f"""
{RED}{BOLD}=== SECURITY ANALYSIS REPORT: MOCK LLM ASSESSMENT ==={RESET}
{BOLD}Attack Classification:{RESET} Automated API Data Scraping / Potential Data Exfiltration

{BOLD}Attacker Profile:{RESET}
- {BOLD}IP Address:{RESET} 203.0.113.88
- {BOLD}User Agent:{RESET} `python-requests/2.31.0` (Python scripting package)
- {BOLD}Target Endpoint:{RESET} `/api/v1/data` (GET method)

{BOLD}Chronological Walkthrough:{RESET}
1. Starting at {BOLD}16:30:00{RESET}, the attacker initiated an aggressive API scraping script, making 500 requests over a duration of 120 seconds.
2. The average query speed was ~4 requests per second.
3. Every single request returned an HTTP 200 OK status, returning large JSON response sizes (averaging 65KB per request).
4. In total, the IP exfiltrated approximately 32.5 MB of API data in 2 minutes.

{BOLD}Impact & Recommendations:{RESET}
- {YELLOW}{BOLD}Severity: MEDIUM.{RESET} An automated script successfully scraped internal catalog or user database API tables. This represents a potential compliance violation and data leakage issue.
- {BOLD}Immediate Actions:{RESET}
  1. Temporary block IP `203.0.113.88`.
  2. Verify what authorization credentials (API token, JWT) were used by this IP to bypass rate limits.
- {BOLD}Long-term Mitigation:{RESET}
  1. Implement strict API Rate Limiting (e.g., maximum 60 requests per minute per authenticated user).
  2. Implement OAuth2 authentication and scopes, verifying that anonymous scripts cannot fetch bulk records.
  3. Add anomaly detection to detect rapid paginated queries (e.g. sequentially querying `page=0` through `page=500` in seconds).
"""
}

def query_duckdb_for_anomalies(db_path):
    print(f"{BLUE}[INFO]{RESET} Querying DuckDB database at '{db_path}' for anomalies...")
    conn = duckdb.connect(db_path)
    
    anomalies = []

    # 1. Check for brute-force failed login bursts
    # Criteria: > 5 failed logins within a 1-minute interval from a single IP
    brute_force_query = """
        SELECT 
            date_trunc('minute', timestamp) AS timeframe,
            ip_address,
            COUNT(*) AS failed_attempts
        FROM server_logs
        WHERE status_code = 401 AND path LIKE '%login%'
        GROUP BY timeframe, ip_address
        HAVING COUNT(*) >= 5
        ORDER BY failed_attempts DESC
    """
    bf_results = conn.execute(brute_force_query).fetchall()
    for row in bf_results:
        anomalies.append({
            "type": "Brute Force Logins",
            "timeframe": row[0],
            "ip_address": row[1],
            "details": f"{row[2]} failed logins in 1-minute window"
        })

    # 2. Check for SQL Injection or web scan signatures
    # Criteria: > 3 errors/suspicious paths from a single IP in 1 minute
    scan_query = """
        SELECT 
            date_trunc('minute', timestamp) AS timeframe,
            ip_address,
            COUNT(*) AS scan_attempts
        FROM server_logs
        WHERE status_code >= 400 
          AND (
              path LIKE '%''%' OR 
              path LIKE '%UNION%' OR 
              path LIKE '%SELECT%' OR 
              path LIKE '%passwd%' OR 
              path LIKE '%..%' OR
              user_agent LIKE '%sqlmap%'
          )
        GROUP BY timeframe, ip_address
        HAVING COUNT(*) >= 3
        ORDER BY scan_attempts DESC
    """
    scan_results = conn.execute(scan_query).fetchall()
    for row in scan_results:
        anomalies.append({
            "type": "Web Scan / SQL Injection",
            "timeframe": row[0],
            "ip_address": row[1],
            "details": f"{row[2]} suspicious probes/failures in 1-minute window"
        })

    # 3. Check for high-volume API scraping
    # Criteria: > 100 requests in 1 minute from a single IP
    scraping_query = """
        SELECT 
            date_trunc('minute', timestamp) AS timeframe,
            ip_address,
            COUNT(*) AS request_count,
            ROUND(SUM(response_size) / (1024 * 1024), 2) AS total_mb
        FROM server_logs
        GROUP BY timeframe, ip_address
        HAVING COUNT(*) >= 100
        ORDER BY request_count DESC
    """
    scraping_results = conn.execute(scraping_query).fetchall()
    for row in scraping_results:
        anomalies.append({
            "type": "API Data Scraping",
            "timeframe": row[0],
            "ip_address": row[1],
            "details": f"{row[2]} requests ({row[3]} MB) in 1-minute window"
        })

    conn.close()
    return anomalies

def fetch_logs_for_analysis(db_path, ip_address, timeframe):
    """
    Fetches the log lines for a specific IP address around the suspicious timeframe.
    We grab logs from that IP within a +/- 2 minute window of the timeframe for security context.
    """
    conn = duckdb.connect(db_path)
    
    # DuckDB handles dates natively. Let's select logs for that IP address 
    # between timeframe - 2 mins and timeframe + 2 mins
    query = """
        SELECT timestamp, ip_address, method, path, status_code, response_size, user_agent
        FROM server_logs
        WHERE ip_address = ?
          AND timestamp >= ? - INTERVAL '2 minute'
          AND timestamp <= ? + INTERVAL '2 minute'
        ORDER BY timestamp ASC
    """
    results = conn.execute(query, (ip_address, timeframe, timeframe)).fetchall()
    conn.close()
    
    # Format logs into a CSV-like text block for prompt payload
    log_lines = ["timestamp,ip_address,method,path,status_code,response_size,user_agent"]
    for row in results:
        # Convert timestamp to string format
        ts_str = row[0].strftime("%Y-%m-%d %H:%M:%S")
        log_lines.append(f"{ts_str},{row[1]},{row[2]},{row[3]},{row[4]},{row[5]},{row[6]}")
        
    return "\n".join(log_lines)

def run_llm_analysis(log_data, ip_address):
    api_key = os.getenv("GEMINI_API_KEY")
    
    prompt = f"""You are an expert Cyber Security Analyst and Incident Responder.
Below are a set of web server logs from a suspicious timeframe:

```csv
{log_data}
```

Analyze the logs and write a brief report covering:
1. Attack Classification: What type of attack pattern is this? (e.g. Login Brute Force, Web Vulnerability Scan, API Scraping, etc.)
2. Attacker Profile: IP address, user agent, and target endpoints.
3. Chronological Walkthrough: Explain step-by-step what the attacker did. Did they succeed? (Look for status codes or subsequent actions, like admin access or successful logins).
4. Impact & Recommendations: What is the potential impact, and what mitigation steps should be taken?

Format your response in clean Markdown with clear headings."""

    # Check if Gemini API key is configured
    if api_key:
        print(f"{GREEN}[INFO]{RESET} Gemini API Key detected. Initializing Gemini Client...")
        try:
            import google.generativeai as genai
            genai.configure(api_key=api_key)
            model = genai.GenerativeModel('gemini-2.5-flash')
            
            print(f"{BLUE}[INFO]{RESET} Dispatching log payload to Gemini...")
            response = model.generate_content(prompt)
            return response.text
        except Exception as e:
            print(f"{RED}[ERROR]{RESET} Gemini API execution failed: {e}")
            print(f"{YELLOW}[INFO]{RESET} Falling back to local/mock analysis...")
    else:
        print(f"{YELLOW}[WARNING]{RESET} GEMINI_API_KEY environment variable not set.")
        print(f"{YELLOW}[INFO]{RESET} Displaying LLM System Prompt that would be sent:")
        print("-" * 80)
        print(f"{CYAN}{prompt}{RESET}")
        print("-" * 80)
        print(f"{BLUE}[INFO]{RESET} Running in Mock LLM Mode to analyze this pattern...")
        
    # Return the high-quality mock assessment
    return MOCK_REPORTS.get(ip_address, f"\n{RED}[MOCK]{RESET} Unknown Attack Pattern detected from IP {ip_address}.\n")

def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    db_path = os.path.join(script_dir, "logs.db")
    
    if not os.path.exists(db_path):
        print(f"{RED}[ERROR]{RESET} Database file logs.db not found at {db_path}.")
        print("Please run generate_logs.py and ingest_logs.py first.")
        return
        
    print("=" * 80)
    print(f"{BLUE}{BOLD}STARTING DUCK-HUNTER DETECTOR & ANALYSIS PIPELINE{RESET}")
    print("=" * 80)
    
    # 1. Query DuckDB for anomaly frames
    anomalies = query_duckdb_for_anomalies(db_path)
    
    if not anomalies:
        print(f"{GREEN}[SUCCESS]{RESET} No anomalies detected in server logs.")
        return
        
    print(f"{RED}[ALERT]{RESET} Detected {len(anomalies)} suspicious timeframe(s) in DuckDB:\n")
    for idx, anomaly in enumerate(anomalies, 1):
        print(f"  {BOLD}{idx}. [{anomaly['type']}]{RESET}")
        print(f"     Timeframe:  {anomaly['timeframe']}")
        print(f"     Attacker IP: {anomaly['ip_address']}")
        print(f"     Trigger:     {anomaly['details']}\n")
        
    # 2. Extract logs and analyze each anomaly
    for idx, anomaly in enumerate(anomalies, 1):
        print("=" * 80)
        print(f"{CYAN}{BOLD}ANALYZING INCIDENT #{idx}: {anomaly['type']} from IP {anomaly['ip_address']}{RESET}")
        print("=" * 80)
        
        # Fetch actual log rows (+/- 2 minute window of timeframe)
        log_data = fetch_logs_for_analysis(db_path, anomaly['ip_address'], anomaly['timeframe'])
        
        print(f"{BLUE}[INFO]{RESET} Extracted {len(log_data.splitlines()) - 1} relevant log records for analysis context.")
        
        # Analyze logs via Gemini or Mock
        analysis_report = run_llm_analysis(log_data, anomaly['ip_address'])
        
        print(analysis_report)
        print("\n" + "=" * 80 + "\n")

if __name__ == "__main__":
    main()
