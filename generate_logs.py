import csv
import random
from datetime import datetime, timedelta
import os

def generate_synthetic_logs(output_path, num_records=10000):
    start_time = datetime(2026, 6, 18, 0, 0, 0)
    
    # 1. Setup normal log templates
    normal_ips = [f"192.168.10.{random.randint(10, 250)}" for _ in range(50)] + \
                 [f"203.0.113.{random.randint(1, 50)}" for _ in range(10)] + \
                 [f"198.51.100.{random.randint(1, 20)}" for _ in range(5)]
                 
    paths_and_weights = [
        ("/", 0.15),
        ("/home", 0.20),
        ("/products", 0.15),
        ("/products/detail?id={id}", 0.25),
        ("/cart", 0.08),
        ("/checkout", 0.03),
        ("/static/css/main.css", 0.05),
        ("/static/js/app.js", 0.05),
        ("/api/v1/status", 0.04)
    ]
    
    methods = ["GET", "GET", "GET", "GET", "POST", "GET"]  # heavily biased to GET
    user_agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/121.0"
    ]
    
    logs = []
    
    # We will generate base timestamps spread across 24 hours
    timestamps = [start_time + timedelta(seconds=random.randint(0, 86400)) for _ in range(num_records)]
    timestamps.sort()  # Sort timestamps chronologically
    
    # Let's pre-schedule attacks at specific times
    # Attack 1: Login Brute Force from 192.168.1.150
    # Time: 03:15:00 - 03:17:00 (120 seconds). Let's generate 45 rapid login failures, and finally a success
    attack_1_ip = "192.168.1.150"
    attack_1_time = datetime(2026, 6, 18, 3, 15, 0)
    attack_1_logs = []
    for i in range(45):
        t = attack_1_time + timedelta(seconds=i * 2 + random.uniform(0, 1.5))
        attack_1_logs.append({
            "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
            "ip_address": attack_1_ip,
            "method": "POST",
            "path": "/api/v1/login",
            "status_code": 401,
            "response_size": 124,
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0"
        })
    # Last one is a successful login
    attack_1_logs.append({
        "timestamp": (attack_1_time + timedelta(seconds=92)).strftime("%Y-%m-%d %H:%M:%S"),
        "ip_address": attack_1_ip,
        "method": "POST",
        "path": "/api/v1/login",
        "status_code": 200,
        "response_size": 1024,
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0"
    })
    # And a couple of suspicious follow-up actions
    attack_1_logs.append({
        "timestamp": (attack_1_time + timedelta(seconds=95)).strftime("%Y-%m-%d %H:%M:%S"),
        "ip_address": attack_1_ip,
        "method": "GET",
        "path": "/api/v1/admin/settings",
        "status_code": 200,
        "response_size": 4096,
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0"
    })
    
    # Attack 2: SQL Injection / Vulnerability Scan from 198.51.100.42
    # Time: 10:42:00 - 10:48:00. 20 requests containing payload strings
    attack_2_ip = "198.51.100.42"
    attack_2_start = datetime(2026, 6, 18, 10, 42, 0)
    attack_2_logs = []
    sqli_payloads = [
        "1' OR '1'='1",
        "1' UNION SELECT NULL, username, password FROM users --",
        "1'; DROP TABLE logs; --",
        "1' AND 1=2 --",
        "admin' --",
        "' OR 1=1 LIMIT 1 --"
    ]
    path_traversal_payloads = [
        "/../../../../etc/passwd",
        "/..%2F..%2F..%2Fetc%2Fpasswd",
        "/static/css/../../../../etc/shadow"
    ]
    
    for i in range(25):
        t = attack_2_start + timedelta(seconds=i * 12 + random.randint(0, 5))
        payload_type = random.choice(["sqli", "path", "admin"])
        if payload_type == "sqli":
            path = f"/products/detail?id={random.choice(sqli_payloads)}"
            status = 500  # Database throws error
            size = 2048
        elif payload_type == "path":
            path = random.choice(path_traversal_payloads)
            status = 400  # Bad request or forbidden
            size = 320
        else:
            path = "/admin/config.php"
            status = 404  # Not found
            size = 153
            
        attack_2_logs.append({
            "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
            "ip_address": attack_2_ip,
            "method": "GET",
            "path": path,
            "status_code": status,
            "response_size": size,
            "user_agent": "sqlmap/1.7.12#stable (https://sqlmap.org)"
        })
        
    # Attack 3: API Data Scraping (Exfiltration) from 203.0.113.88
    # Time: 16:30:00 - 16:32:00. 600 requests in 2 minutes.
    attack_3_ip = "203.0.113.88"
    attack_3_start = datetime(2026, 6, 18, 16, 30, 0)
    attack_3_logs = []
    for i in range(500):
        t = attack_3_start + timedelta(seconds=i * 0.24 + random.uniform(0, 0.1))
        attack_3_logs.append({
            "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
            "ip_address": attack_3_ip,
            "method": "GET",
            "path": f"/api/v1/data?page={i}&limit=100",
            "status_code": 200,
            "response_size": random.randint(45000, 85000),  # large payloads
            "user_agent": "python-requests/2.31.0"
        })

    # Now generate the normal logs
    for t in timestamps:
        # Pick a random IP and path
        ip = random.choice(normal_ips)
        path_template, _ = random.choices(paths_and_weights, weights=[w for p, w in paths_and_weights])[0]
        
        # Populate path variables
        if "{id}" in path_template:
            path = path_template.format(id=random.randint(1, 1000))
        else:
            path = path_template
            
        # Select method
        if path.startswith("/checkout") or path.startswith("/cart"):
            method = "POST" if random.random() > 0.4 else "GET"
        else:
            method = random.choice(methods)
            
        # Select status code
        rand_val = random.random()
        if rand_val < 0.94:
            status = 200
        elif rand_val < 0.98:
            status = 302
        elif rand_val < 0.995:
            status = 404
        else:
            status = 500
            
        # Select size
        if status == 200:
            size = random.randint(500, 15000)
        elif status == 302:
            size = 0
        else:
            size = random.randint(100, 1000)
            
        logs.append({
            "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
            "ip_address": ip,
            "method": method,
            "path": path,
            "status_code": status,
            "response_size": size,
            "user_agent": random.choice(user_agents)
        })
        
    # Combine normal logs and attack logs
    all_logs = logs + attack_1_logs + attack_2_logs + attack_3_logs
    
    # Sort all logs by timestamp
    all_logs.sort(key=lambda x: x["timestamp"])
    
    # Write to CSV
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["timestamp", "ip_address", "method", "path", "status_code", "response_size", "user_agent"])
        writer.writeheader()
        writer.writerows(all_logs)
        
    print(f"Successfully generated {len(all_logs)} synthetic server log records at: {output_path}")

if __name__ == "__main__":
    script_dir = os.path.dirname(os.path.abspath(__file__))
    output_csv = os.path.join(script_dir, "server_logs.csv")
    generate_synthetic_logs(output_csv, num_records=10000)
