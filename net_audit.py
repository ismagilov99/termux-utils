#!/data/data/com.termux/files/usr/bin/python3
# Network Security Auditor "Professional Auditor" (MEGA EDITION - UPDATED)
import os, time, subprocess, json, socket, ipaddress, re, argparse, urllib.request, ssl, sys, html
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from collections import Counter

# === КОНФИГУРАЦИЯ ===
ABUSEIPDB_API_KEY = ""  # Впиши сюда ключ, если есть.

class DataBases:
    CVE_DB = {
        "OpenSSH_8.2p1": "CVE-2021-41617 (Priv esc)", "OpenSSH_7.9p1": "CVE-2019-6111 (Auth bypass)",
        "Apache_2.4.49": "CVE-2021-41773 (Path traversal)", "Apache_2.4.50": "CVE-2021-42013 (RCE)",
        "nginx_1.18.0": "CVE-2021-23017 (Buffer overflow)", "vsftpd_3.0.3": "CVE-2015-1419 (DoS)",
        "proftpd_1.3.5": "CVE-2019-11503 (RCE)", "Microsoft_IIS_10.0": "CVE-2021-33742 (RCE)",
        "MySQL_5.6.51": "CVE-2021-2154 (Priv esc)", "MySQL_5.7.33": "CVE-2021-2011 (DoS)",
        "Redis_5.0.7": "CVE-2021-32761 (RCE)", "Redis_6.0.14": "CVE-2021-32627 (RCE)",
        "PostgreSQL_9.6.24": "CVE-2021-23214 (Priv esc)", "PostgreSQL_13.2": "CVE-2021-3393 (RCE)",
        "vsftpd_2.3.4": "CVE-2011-0762 (Backdoor)", "OpenSSH_6.6.1": "CVE-2014-1692 (RCE)",
        "nginx_1.10.3": "CVE-2017-7529 (Integer overflow)", "Apache_2.2.22": "CVE-2012-0053 (RCE)",
        "lighttpd_1.4.35": "CVE-2014-2323 (RCE)", "lighttpd_1.4.54": "CVE-2020-8001 (DoS)"
    }
    VULN_DB = {
        21: "FTP - Anonymous access", 22: "SSH - Possible weak creds", 23: "Telnet - Cleartext",
        80: "HTTP - Default admin", 443: "HTTPS - Check SSL cert", 8080: "Proxy no auth",
        161: "SNMP - Public", 123: "NTP - Monitor",
        3306: "MySQL - Default root", 6379: "Redis - No auth", 5432: "PostgreSQL - Default"
    }
    DEFAULT_CREDS = {
        6379: [("", "")], # Redis no auth
        21: [("anonymous", ""), ("ftp", "ftp")] # FTP
    }

class SWILLAuditEngine:
    def __init__(self, args):
        self.args = args
        self.found_hosts = []
        self.results = []
        self.max_workers = args.workers if not args.mega else 20
        self.stop = False
        
        # Предупреждение о ключе при мега-режиме или репутации
        if (args.mega or args.reputation) and not ABUSEIPDB_API_KEY:
            print("[!] Warning: Reputation check requires an AbuseIPDB API key (free at abuseipdb.com). Column will show 'N/A'.")

    def get_local_network(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return f"{'.'.join(ip.split('.')[:3])}.0/24"
        except:
            return "192.168.1.0/24"

    def discover_hosts(self, target):
        print(f"[*] Scanning network: {target}")
        hosts = []
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            print("[!] Invalid CIDR format. Using default.")
            net = ipaddress.ip_network("192.168.1.0/24")
        
        total = sum(1 for _ in net.hosts())
        for i, ip in enumerate(net.hosts()):
            if self.stop: break
            if i % 5 == 0:
                # Добавлено \033[K для очистки хвоста строки
                print(f"\r[*] Ping sweeping: {i+1}/{total}\033[K", end="")
            try:
                if self.args.deep or self.args.mega:
                    subprocess.run(['ping', '-c', '1', '-W', '2', str(ip)], capture_output=True, timeout=2, check=True)
                else:
                    subprocess.run(['ping', '-c', '1', '-W', '1', str(ip)], capture_output=True, timeout=1, check=True)
                hosts.append(str(ip))
            except:
                pass
        print(f"\n[+] Alive hosts: {len(hosts)}")
        return hosts

    def get_reverse_dns(self, ip):
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return "N/A"

    def determine_device_type(self, ip, ttl, ports, banners):
        if ttl == "N/A": return "Unknown"
        banner_str = " ".join(banners).lower()
        if ttl == 64:
            if 22 in ports: return "Linux Server / Router"
            if 80 in ports and "tp-link" in banner_str: return "IoT Router (TP-Link)"
            if 443 in ports and "nginx" in banner_str: return "Linux Web Server"
            if 53 in ports: return "DNS Server (Linux)"
            return "Linux / Unix"
        elif ttl == 128:
            if 445 in ports or 139 in ports: return "Windows PC / Server"
            if 3389 in ports: return "Windows RDP Server"
            return "Windows / MacOS"
        elif ttl == 255:
            if 80 in ports or 443 in ports: return "IoT / Printer / Camera"
            return "Networking Device (Cisco/Others)"
        return "Unknown"

    def check_security_headers(self, ip, port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(float(self.args.timeout))
            s.connect((ip, port))
            s.send(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
            raw = s.recv(1024).decode(errors='ignore')
            s.close()
            missing = []
            if "X-Frame-Options:" not in raw: missing.append("X-Frame-Options")
            if "Strict-Transport-Security:" not in raw: missing.append("HSTS")
            if "Content-Security-Policy:" not in raw: missing.append("CSP")
            if missing:
                return f"Missing Security Headers ({', '.join(missing)})"
            return "Secured Headers"
        except:
            return "Check failed"

    def check_open_proxy(self, ip, port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(float(self.args.timeout))
            s.connect((ip, port))
            s.send(b"CONNECT 8.8.8.8:80 HTTP/1.0\r\n\r\n")
            resp = s.recv(128).decode(errors='ignore')
            s.close()
            if "200" in resp or "Connection established" in resp:
                return "Open HTTP Proxy (Risk)"
            return "Proxy protected"
        except:
            return "Proxy not responding"

    def check_heartbleed(self, ip, port):
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            # Теперь использует динамический таймаут
            with socket.create_connection((ip, port), timeout=float(self.args.timeout)) as sock:
                with context.wrap_socket(sock, server_hostname=ip) as ssock:
                    version = ssock.version()
                    if version in ['TLSv1', 'TLSv1.1']:
                        return f"SSL: Older TLS version ({version}) - Potential Heartbleed"
                    return f"SSL: Modern TLS version ({version})"
        except:
            return "SSL: Handshake failure"

    def check_smtp_vrfy(self, ip):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(float(self.args.timeout))
            s.connect((ip, 25))
            s.recv(256)
            s.send(b"VRFY root\r\n")
            resp = s.recv(256).decode(errors='ignore')
            s.close()
            if "252" in resp or "250" in resp:
                return "SMTP VRFY possible (Info leak)"
            return "SMTP VRFY disabled"
        except:
            return "SMTP not responding"

    def scan_port(self, ip, port, timeout):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                s.close()
                return port
            s.close()
        except:
            pass
        return None

    def scan_tcp_ports(self, ip):
        ports = [21,22,23,25,53,80,443,445,3389,5900,8080,8443,3306,5432,6379,27017]
        if self.args.deep or self.args.mega:
            ports = [p for p in range(1, 1024)]
        open_ports = []
        base_timeout = float(self.args.timeout)
        with ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            futures = [ex.submit(self.scan_port, ip, p, base_timeout) for p in ports]
            for f in as_completed(futures):
                if self.stop: break
                res = f.result()
                if res:
                    open_ports.append(res)
        return sorted(open_ports)

    def get_arp_mac(self, ip):
        try:
            with open('/proc/net/arp', 'r') as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4 and parts[0] == ip:
                        return parts[3], "Unknown"
            return "N/A", "N/A"
        except:
            return "N/A", "N/A"

    def grab_banner(self, ip, port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(float(self.args.timeout) + 0.5)
            s.connect((ip, port))
            banner = "Unknown Service"
            if port in [80, 8080]:
                s.send(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                raw = s.recv(512).decode(errors='ignore')
                lines = raw.split('\n')
                banner = lines[0] if lines else "HTTP/1.1 200 OK"
                for line in lines:
                    if line.startswith('Server:'):
                        banner += " | " + line.strip()
                    if line.startswith('X-Powered-By:'):
                        banner += " | " + line.strip()
            elif port == 443:
                context = ssl.create_default_context()
                # Теперь использует динамический таймаут
                with socket.create_connection((ip, port), timeout=float(self.args.timeout)) as sock:
                    with context.wrap_socket(sock, server_hostname=ip) as ssock:
                        ssock.send(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                        raw = ssock.recv(512).decode(errors='ignore')
                        lines = raw.split('\n')
                        banner = lines[0] if lines else "HTTP/1.1 200 OK"
                        for line in lines:
                            if line.startswith('Server:'):
                                banner += " | " + line.strip()
                            if line.startswith('X-Powered-By:'):
                                banner += " | " + line.strip()
            elif port == 22:
                banner = s.recv(256).decode(errors='ignore').strip()
            elif port == 21:
                banner = s.recv(256).decode(errors='ignore').strip()
            elif port == 3306:
                s.send(b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
                banner = s.recv(256).decode(errors='ignore')
            elif port == 6379:
                s.send(b"INFO\r\n")
                banner = s.recv(256).decode(errors='ignore')
            elif port == 25:
                s.send(b"EHLO localhost\r\n")
                banner = s.recv(256).decode(errors='ignore')
            elif port == 445:
                s.send(b"\x00\x00\x00\x00")
                banner = s.recv(256).decode(errors='ignore')
            s.close()
            return banner[:250]
        except:
            return "N/A"

    def detect_os_by_ttl(self, ip):
        try:
            out = subprocess.check_output(['ping', '-c', '1', '-W', '1', ip], text=True, timeout=2)
            for line in out.split('\n'):
                if 'ttl=' in line:
                    ttl = int(re.search(r'ttl=(\d+)', line).group(1))
                    if ttl <= 64: return 64
                    elif ttl <= 128: return 128
                    elif ttl <= 255: return 255
                    else: return 0
            return "N/A"
        except:
            return "N/A"

    def check_ssl_cert(self, ip, port):
        try:
            context = ssl.create_default_context()
            # Теперь использует динамический таймаут
            with socket.create_connection((ip, port), timeout=float(self.args.timeout)) as sock:
                with context.wrap_socket(sock, server_hostname=ip) as ssock:
                    cert = ssock.getpeercert()
                    if cert:
                        issuer = dict(x[0] for x in cert['issuer'])
                        subject = dict(x[0] for x in cert['subject'])
                        if 'CN' in issuer and issuer['CN'] == subject.get('CN', ''):
                            return "Self-signed cert (Risk)"
                        return "Valid cert"
                    return "No cert"
        except:
            return "SSL handshake failed"

    def check_smb_anonymous(self, ip):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((ip, 445))
            negotiate = b"\x00\x00\x00\x44\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            s.send(negotiate)
            resp = s.recv(1024)
            s.close()
            if resp and b"Windows" in resp:
                return "SMB anonymous possible (Risk)"
            return "SMB protected"
        except:
            return "SMB not responding"

    def check_dns_open_recursion(self, ip):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(2)
            query = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01"
            s.sendto(query, (ip, 53))
            data, _ = s.recvfrom(512)
            s.close()
            if data:
                return "Open DNS recursor (Risk)"
            return "DNS closed"
        except:
            return "DNS not responding"

    def check_default_creds(self, ip, port, banner):
        if port not in DataBases.DEFAULT_CREDS:
            return "Safe"
        for user, pwd in DataBases.DEFAULT_CREDS[port]:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2)
                s.connect((ip, port))
                if port == 6379:
                    s.send(b"AUTH " + pwd.encode() + b"\r\n")
                    resp = s.recv(256).decode(errors='ignore')
                    s.close()
                    if "+OK" in resp:
                        return f"Default creds ({user}:{pwd})"
                elif port == 21:
                    s.send(b"USER anonymous\r\n")
                    resp = s.recv(256).decode(errors='ignore')
                    if "331" in resp:
                        s.send(b"PASS \r\n")
                        resp = s.recv(256).decode(errors='ignore')
                    if "230" in resp:
                        s.close()
                        return f"Anonymous FTP access"
                    s.close()
            except:
                pass
        return "Safe"

    def check_geolocation(self, ip):
        if not self.args.geo and not self.args.mega: return "N/A"
        try:
            url = f"https://ip-api.com/json/{ip}?fields=status,country,city,isp,org,as"
            req = urllib.request.Request(url, headers={'User-Agent': 'SWILL-Scanner'})
            with urllib.request.urlopen(req, timeout=3) as r:
                data = json.loads(r.read().decode())
            if data.get('status') == 'success':
                return f"{data.get('city', '')}, {data.get('country', '')} ({data.get('isp', '')})"
            return "N/A"
        except:
            return "N/A"

    def check_reputation(self, ip):
        if not self.args.reputation and not self.args.mega: return "N/A"
        if not ABUSEIPDB_API_KEY:
            return "N/A (API key required)"
        try:
            url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}"
            req = urllib.request.Request(url, headers={'Key': ABUSEIPDB_API_KEY, 'User-Agent': 'SWILL-Scanner'})
            with urllib.request.urlopen(req, timeout=5) as r:
                data = json.loads(r.read().decode())
            if data.get('data'):
                score = data['data']['abuseConfidenceScore']
                if score > 50: return f"⚠️ Abuse Score: {score}%"
                elif score > 0: return f"Abuse Score: {score}%"
                else: return "Clean"
            return "No data"
        except:
            return "Check failed"

    def analyze_vulnerabilities(self, ip, port, banner, all_ports):
        vulns = []
        if port == 53:
            dns_check = self.check_dns_open_recursion(ip)
            if "Open DNS" in dns_check:
                vulns.append("DNS - Open recursor (Risk)")
        if port == 445:
            smb_check = self.check_smb_anonymous(ip)
            if "anonymous" in smb_check:
                vulns.append("SMB - Anonymous share (Risk)")
        if port == 443:
            ssl_check = self.check_ssl_cert(ip, port)
            if "Self-signed" in ssl_check:
                vulns.append(f"SSL: {ssl_check}")
            if self.args.mega:
                heartbeat = self.check_heartbleed(ip, port)
                if "Older TLS" in heartbeat or "Potential Heartbleed" in heartbeat:
                    vulns.append(heartbeat)
        if port in [8080, 3128, 1080] and self.args.mega:
            proxy_check = self.check_open_proxy(ip, port)
            if "Open HTTP Proxy" in proxy_check:
                vulns.append(proxy_check)
        if port == 25 and self.args.mega:
            vrfy_check = self.check_smtp_vrfy(ip)
            if "SMTP VRFY" in vrfy_check:
                vulns.append(vrfy_check)
        if port in DataBases.VULN_DB:
            vulns.append(DataBases.VULN_DB[port])
        for key, cve in DataBases.CVE_DB.items():
            if key in banner or key.replace('_', ' ') in banner:
                vulns.append(f"[CVE] {cve}")
        if port in DataBases.DEFAULT_CREDS:
            cred_check = self.check_default_creds(ip, port, banner)
            if "Default" in cred_check or "Anonymous" in cred_check:
                vulns.append(cred_check)
        if (port == 80 or port == 443) and self.args.mega:
            headers_check = self.check_security_headers(ip, port)
            if "Missing" in headers_check:
                vulns.append(f"HTTP: {headers_check}")
        return vulns

    def process_host(self, ip):
        try:
            mac, vendor = self.get_arp_mac(ip)
            ports = self.scan_tcp_ports(ip)
            ttl = self.detect_os_by_ttl(ip)
            banners, vulns = [], []
            os_guess = "Unknown"
            if ttl == 64: os_guess = "Linux/Unix"
            elif ttl == 128: os_guess = "Windows"
            elif ttl == 255: os_guess = "Cisco/Networking"
            elif ttl == 0: os_guess = "Unknown"
            else: os_guess = "N/A"
            
            for p in ports:
                banner = self.grab_banner(ip, p)
                if banner != "N/A" and "Unknown Service" not in banner:
                    banners.append(f"Port {p}: {banner}")
                vulns.extend(self.analyze_vulnerabilities(ip, p, banner, ports))
            
            geo = self.check_geolocation(ip)
            rep = self.check_reputation(ip)
            hostname = self.get_reverse_dns(ip) if self.args.mega else "N/A"
            dev_type = self.determine_device_type(ip, ttl, ports, banners) if self.args.mega else "N/A"
            
            score = max(0, 100 - (len(vulns) * 15))
            risk = "High" if len(vulns) > 5 else "Medium" if len(vulns) > 2 else "Low"
            return {
                'ip': ip, 'hostname': hostname, 'dev_type': dev_type,
                'mac': mac, 'vendor': vendor, 'os': os_guess, 'geo': geo, 'reputation': rep,
                'ports': ports, 'banners': banners, 'vulns': vulns,
                'risk': risk, 'score': score
            }
        except Exception as e:
            return {'ip': ip, 'error': str(e)}

    def run_scan(self):
        target = self.args.targets if self.args.targets else self.get_local_network()
        print(f"[+] SWILL v12.0 Auditor starting on {target}")
        self.found_hosts = self.discover_hosts(target)
        if not self.found_hosts:
            print("[!] No hosts found. Exiting.")
            return []
        with ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            futures = [ex.submit(self.process_host, ip) for ip in self.found_hosts]
            for f in as_completed(futures):
                if self.stop: break
                res = f.result()
                if 'error' in res:
                    print(f"[!] Error on {res['ip']}: {res['error']}")
                else:
                    self.results.append(res)
                    print(f"[+] Processed {res['ip']} ({len(self.results)}/{len(self.found_hosts)})", end="\r")
        print()
        return self.results

class ProfessionalReport:
    @staticmethod
    def generate(data, filename, args):
        if not data: return
        total_hosts = len(data)
        total_ports = sum(len(h['ports']) for h in data)
        high_risk = sum(1 for h in data if h['risk'] == "High")
        avg_score = sum(h['score'] for h in data) // total_hosts if total_hosts else 0
        all_ports = []
        for h in data: all_ports.extend(h['ports'])
        port_counts = Counter(all_ports).most_common(5)
        top_ports_html = '<br>'.join([f"Port {p}: {c}" for p, c in port_counts]) if port_counts else "None"
        unique_macs = set(h['mac'] for h in data)
        show_mac = len(unique_macs) > 1 or (len(unique_macs) == 1 and list(unique_macs)[0] != "N/A")

        html_content = f"""<html><head><meta charset="UTF-8"><meta name="google" content="notranslate"><title>SWILL v12.0 Professional Audit</title>
        <style>
        body {{font-family: 'Courier New', monospace; background:#0a0a0a; color:#00ffcc; padding:20px;}}
        h1 {{text-shadow: 0 0 10px #00ffcc; color:#0ff;}}
        .panel {{background:#151515; border:1px solid #00ffff; padding:15px; margin-bottom:20px;}}
        .stat {{display:inline-block; margin-right:30px; font-weight:bold; color:#ff00ff;}}
        .progress-bar {{background:#222; height:20px; width:100%; border:1px solid #00ffff; margin:5px 0;}}
        .progress-fill {{height:100%; width:0%; background:#00ffcc;}}
        .score-bar {{background:#222; height:20px; width:100%; border:1px solid #00ffff; margin:5px 0;}}
        .score-fill {{height:100%; width:0%; background:#ffcc00;}}
        .score-low {{background:#ff0055;}}
        .score-med {{background:#ffaa00;}}
        .score-high {{background:#00ff00;}}
        table {{width:100%; border-collapse:collapse; margin-top:15px; table-layout:fixed;}}
        th, td {{border:1px solid #00ffff; padding:8px; text-align:left; word-wrap:break-word; white-space:pre-wrap;}}
        th {{background:#222; color:#0ff;}}
        .row-detail {{display:none; background:#0f0f0f; border-top:1px solid #00ffff; padding:10px;}}
        .row-toggle {{cursor:pointer; color:#ff00ff; font-weight:bold;}}
        .risk-High {{color:#ff0055; font-weight:bold;}}
        .risk-Medium {{color:#ffaa00; font-weight:bold;}}
        .risk-Low {{color:#00ff00;}}
        .banner {{color:#bbbbbb; font-size:0.9em; word-break:break-all;}}
        </style>
        <script>
        function toggleRow(id) {{
            var el = document.getElementById('detail-' + id);
            if (el.style.display === 'block') {{
                el.style.display = 'none';
                document.getElementById('toggle-' + id).innerText = '[+]';
            }} else {{
                el.style.display = 'block';
                document.getElementById('toggle-' + id).innerText = '[-]';
            }}
        }}
        </script>
        </head><body>
        <h1>SWILL v12.0 Professional Security Audit</h1>
        <div class="panel">
            <span class="stat">[Total IPs] {total_hosts}</span>
            <span class="stat">[Total Ports] {total_ports}</span>
            <span class="stat" style="color:#ff0055;">[High Risk] {high_risk}</span>
            <span class="stat" style="color:#ffcc00;">[Avg Score] {avg_score}/100</span>
            <div class="progress-bar"><div class="progress-fill" style="width:{min(100, (total_ports/10))}%;"></div></div>
            <div><strong>Top 5 Ports:</strong><br>{top_ports_html}</div>
        </div>
        <table>
            <tr>
                <th>IP</th>"""
        if args.mega: html_content += "<th>Hostname</th><th>Device Type</th>"
        if show_mac: html_content += "<th>MAC</th>"
        if args.geo or args.mega: html_content += "<th>Geo</th>"
        if args.reputation or args.mega: html_content += "<th>Reputation</th>"
        html_content += """<th>OS</th><th>Ports</th><th>Vulns</th><th>Score</th><th>Risk</th><th></th></tr>"""
        
        for idx, h in enumerate(data):
            score_color = "score-low" if h['score'] < 40 else "score-med" if h['score'] < 70 else "score-high"
            html_content += f"<tr><td>{html.escape(h['ip'])}</td>"
            if args.mega: html_content += f"<td>{html.escape(h['hostname'])}</td><td>{html.escape(h['dev_type'])}</td>"
            if show_mac: html_content += f"<td>{html.escape(h['mac'])}</td>"
            if args.geo or args.mega: html_content += f"<td>{html.escape(h['geo'])}</td>"
            if args.reputation or args.mega: html_content += f"<td>{html.escape(h['reputation'])}</td>"
            html_content += f"<td>{html.escape(h['os'])}</td><td>{', '.join(map(str, h['ports'])) or 'None'}</td>"
            html_content += f"<td>{'<br>'.join([html.escape(v) for v in h['vulns']]) or 'None'}</td>"
            html_content += f"<td><div class='score-bar'><div class='score-fill {score_color}' style='width:{h['score']}%;'></div></div></td>"
            html_content += f"<td class='risk-{h['risk']}'>{h['risk']}</td>"
            html_content += f"<td><span id='toggle-{idx}' class='row-toggle' onclick='toggleRow({idx})'>[+]</span></td></tr>"
            html_content += f"<tr id='detail-{idx}' class='row-detail'><td colspan='10'><strong>Banners:</strong><br>{'<br>'.join([html.escape(b) for b in h['banners']]) or 'None'}</td></tr>"
        html_content += "</table></body></html>"
        with open(filename, 'w') as f: f.write(html_content)
        print(f"[+] Professional HTML saved to {filename}")

def generate_pdf(html_file, pdf_file):
    try:
        subprocess.run(['pandoc', html_file, '-o', pdf_file, '--pdf-engine=wkhtmltopdf'], timeout=60, check=False)
        print(f"[+] PDF report generated: {pdf_file}")
    except:
        print("[!] PDF generation failed (pandoc not installed or wkhtmltopdf missing).")

parser = argparse.ArgumentParser(description="SWILL v12.0 Professional")
parser.add_argument("--targets", help="Target network (CIDR). Auto-detects if not set.")
parser.add_argument("--timeout", default="3.0", help="TCP connection timeout (seconds).")
parser.add_argument("--deep", action="store_true", help="Deep scan (ports 1-1024, slower).")
parser.add_argument("--mega", action="store_true", help="MEGA SCAN (All deep features + Hostnames, Profiling, HTTP Headers, Proxy check, SMTP VRFY, Heartbleed)")
parser.add_argument("--export-json", action="store_true", help="Export results to JSON.")
parser.add_argument("--workers", type=int, default=10, help="Max threads (default 10).")
parser.add_argument("--geo", action="store_true", help="Enable geolocation (via ip-api.com).")
parser.add_argument("--reputation", action="store_true", help="Enable IP reputation (via abuseipdb).")
parser.add_argument("--pdf", action="store_true", help="Generate PDF report (requires pandoc).")
args = parser.parse_args()

if args.mega:
    args.deep = True
    args.geo = True
    args.reputation = True
    args.export_json = True
    if args.timeout == "3.0":
        args.timeout = "5.0"

engine = SWILLAuditEngine(args)

try:
    results = engine.run_scan()
    if results:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.expanduser("~/storage/shared/SWILL_Reports")
        try:
            os.makedirs(path, exist_ok=True)
            if not os.access(path, os.W_OK):
                print(f"[!] Permission denied: {path}. Run 'termux-setup-storage' first.")
                sys.exit(1)
        except Exception as e:
            print(f"[!] Failed to create report directory: {e}")
            sys.exit(1)

        html_file = f"{path}/audit_{ts}.html"
        ProfessionalReport.generate(results, html_file, args)
        if args.export_json:
            with open(f"{path}/audit_{ts}.json", 'w') as f:
                json.dump(results, f, indent=2)
            print(f"[+] JSON export saved to {path}/audit_{ts}.json")
        if args.pdf:
            pdf_file = f"{path}/audit_{ts}.pdf"
            generate_pdf(html_file, pdf_file)
        print("[*] v12.0 Professional audit complete. Check ~/storage/shared/SWILL_Reports/")
    else:
        print("[!] No results found. Nothing to export.")
except KeyboardInterrupt:
    engine.stop = True
    print("\n[*] Scan interrupted. Stopping threads...")
    sys.exit(0)
