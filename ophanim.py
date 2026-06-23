"""
╔══════════════════════════════════════════════════════════════════════╗
║  NETSCOPE v5.0 — SIGINT · Network Intelligence Platform              ║
║  Deep Protocol Fingerprint · CVE Correlation · Risk Scoring          ║
║  Real-Time Map · OSINT Enrichment · Host Intelligence Reports        ║
╠══════════════════════════════════════════════════════════════════════╣
║  pip install geoip2 folium requests                                  ║
║  GeoLite2-City.mmdb: https://dev.maxmind.com/geoip/geolite2-free-   ║
╚══════════════════════════════════════════════════════════════════════╝
"""

import socket, ssl, csv, os, sys, glob, time, json, re
import threading, ipaddress, hashlib, struct, base64
import http.server, webbrowser, urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

# ── Banner ─────────────────────────────────────────────────────────────
BANNER = r"""
  ███╗   ██╗███████╗████████╗███████╗ ██████╗ ██████╗ ██████╗ ███████╗
  ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔═══██╗██╔══██╗██╔════╝
  ██╔██╗ ██║█████╗     ██║   ███████╗██║     ██║   ██║██████╔╝█████╗
  ██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██║   ██║██╔═══╝ ██╔══╝
  ██║ ╚████║███████╗   ██║   ███████║╚██████╗╚██████╔╝██║     ███████╗
  ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝ ╚═════╝ ╚═╝     ╚══════╝
  ════════════════════════════════════════════════════════════════════
   SIGINT · Network Intelligence Platform v5.0  |  100% Real Data
   Deep Fingerprint · CVE Correlation · OSINT Enrichment · Risk Score
  ════════════════════════════════════════════════════════════════════
"""
print(BANNER)
print("=" * 70)
print("📦 Verificando dependências...")

deps_ok = True
try:
    import geoip2.database, geoip2.errors
except ImportError:
    print("✗ geoip2  →  pip install geoip2"); deps_ok = False
try:
    import folium
    from folium.plugins import MarkerCluster
except ImportError:
    print("✗ folium  →  pip install folium"); deps_ok = False
try:
    import requests as _req_lib
    _REQUESTS_OK = True
except ImportError:
    _REQUESTS_OK = False
    print("⚠ requests não instalado — enrichment WHOIS/BGP desabilitado (pip install requests)")

if not deps_ok:
    input("\nPressione Enter para sair..."); sys.exit(1)
print("✓ Todas as bibliotecas essenciais OK")

# ── GeoLite2 ───────────────────────────────────────────────────────────
def find_mmdb():
    cands = [
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "GeoLite2-City.mmdb"),
        os.path.join(os.getcwd(), "GeoLite2-City.mmdb"),
        os.path.join(os.path.expanduser("~"), "Downloads", "GeoLite2-City.mmdb"),
        os.path.join(os.path.expanduser("~"), "Desktop",   "GeoLite2-City.mmdb"),
        os.path.join(os.path.expanduser("~"), "Documents", "GeoLite2-City.mmdb"),
    ]
    for f in glob.glob(os.path.join(os.path.expanduser("~"), "Downloads", "**", "GeoLite2-City.mmdb"), recursive=True):
        cands.append(f)
    for p in cands:
        if os.path.isfile(p): return p
    return None

GEOIP_DB_PATH = find_mmdb()
if GEOIP_DB_PATH:
    print(f"✓ GeoLite2-City.mmdb → {GEOIP_DB_PATH}")
else:
    print("✗ GeoLite2-City.mmdb não encontrado!")
    print("  Download: https://dev.maxmind.com/geoip/geolite2-free-geolocation-data")
    custom = input("  Caminho manual (Enter para continuar sem geo): ").strip().strip('"')
    GEOIP_DB_PATH = custom if custom and os.path.isfile(custom) else None
    print(f"✓ Usando: {GEOIP_DB_PATH}" if GEOIP_DB_PATH else "  ⚠ Sem geolocalização.")

# ── Paths ──────────────────────────────────────────────────────────────
SCRIPT_DIR  = os.path.dirname(os.path.abspath(__file__))
CSV_OUTPUT  = os.path.join(SCRIPT_DIR, "devices.csv")
MAP_OUTPUT  = os.path.join(SCRIPT_DIR, "mapa.html")
JSON_OUTPUT = os.path.join(SCRIPT_DIR, "scan_live.json")

# ── Configuração ──────────────────────────────────────────────────────
CONNECT_TIMEOUT = 2.5
BANNER_TIMEOUT  = 3.5
HTTP_TIMEOUT    = 6.0
MAX_WORKERS     = 80
HTTP_PORT       = 8765

# ── Portas alvo expandidas ────────────────────────────────────────────
TARGET_PORTS = [
    # Protocolos comuns
    21, 22, 23, 25, 53, 69, 79, 80, 110, 111, 113, 123,
    143, 161, 179, 389, 443, 445, 465, 514, 515, 587,
    631, 636, 993, 995,
    # Bancos de dados
    1433, 1434, 1521, 2483, 3306, 5432, 5984, 6379,
    7474, 8086, 8529, 9042, 9200, 27017, 28017,
    # Serviços corporativos / cloud
    1080, 1194, 1723, 2049, 2181, 2222, 2375, 2376,
    3000, 3128, 3268, 3389, 4443, 4567, 4848,
    5000, 5432, 5672, 5900, 5985, 5986,
    6443, 6667, 7000, 7001, 7070, 7443,
    8000, 8080, 8088, 8161, 8443, 8444, 8500, 8888,
    9000, 9090, 9100, 9300, 9418, 9999, 10000,
    11211, 15672, 27017, 50070, 50000,
]

TARGET_PORTS = sorted(set(TARGET_PORTS))

# ── Metadados de porta completos ──────────────────────────────────────
PORT_META = {
    21:    ("FTP",            "alto",    "📁", "File Transfer Protocol"),
    22:    ("SSH",            "medio",   "🔐", "Secure Shell"),
    23:    ("Telnet",         "critico", "☠️",  "Telnet – plaintext credential exposure"),
    25:    ("SMTP",           "medio",   "📧", "Mail Transfer Agent"),
    53:    ("DNS",            "baixo",   "🌐", "Domain Name System"),
    69:    ("TFTP",           "alto",    "📂", "Trivial FTP – unauthenticated"),
    79:    ("Finger",         "medio",   "👤", "Finger – user enumeration"),
    80:    ("HTTP",           "baixo",   "🌍", "Web Server (plaintext)"),
    110:   ("POP3",           "medio",   "📬", "Post Office Protocol v3"),
    111:   ("RPCBind",        "alto",    "⚙️",  "Remote Procedure Call Portmapper"),
    113:   ("Ident",          "medio",   "👤", "Identification Protocol"),
    123:   ("NTP",            "baixo",   "🕐", "Network Time Protocol"),
    143:   ("IMAP",           "medio",   "📬", "Internet Message Access Protocol"),
    161:   ("SNMP",           "critico", "📡", "Simple Network Management – community string"),
    179:   ("BGP",            "alto",    "🔀", "Border Gateway Protocol"),
    389:   ("LDAP",           "alto",    "🗂️",  "Lightweight Directory Access Protocol"),
    443:   ("HTTPS",          "baixo",   "🔒", "Secure Web Server"),
    445:   ("SMB",            "critico", "💀", "Server Message Block – EternalBlue vector"),
    465:   ("SMTPS",          "baixo",   "📧", "Secure Mail Transfer"),
    514:   ("Syslog",         "alto",    "📋", "Syslog – log injection possible"),
    515:   ("LPD",            "medio",   "🖨️",  "Line Printer Daemon"),
    587:   ("SMTP-TLS",       "baixo",   "📧", "Mail Submission with TLS"),
    631:   ("IPP",            "medio",   "🖨️",  "Internet Printing Protocol"),
    636:   ("LDAPS",          "baixo",   "🗂️",  "LDAP over SSL"),
    993:   ("IMAPS",          "baixo",   "📬", "Secure IMAP"),
    995:   ("POP3S",          "baixo",   "📬", "Secure POP3"),
    1080:  ("SOCKS",          "alto",    "🔀", "SOCKS Proxy"),
    1194:  ("OpenVPN",        "medio",   "🔐", "OpenVPN UDP/TCP"),
    1433:  ("MSSQL",          "alto",    "🗄️",  "Microsoft SQL Server"),
    1434:  ("MSSQL-UDP",      "alto",    "🗄️",  "MSSQL Browser Service"),
    1521:  ("Oracle",         "alto",    "🗄️",  "Oracle TNS Listener"),
    1723:  ("PPTP",           "alto",    "🔐", "Point-to-Point Tunneling"),
    2049:  ("NFS",            "critico", "💾", "Network File System – unauthenticated mount"),
    2181:  ("Zookeeper",      "alto",    "🐘", "Apache Zookeeper"),
    2222:  ("SSH-Alt",        "medio",   "🔐", "SSH on alternate port"),
    2375:  ("Docker",         "critico", "🐳", "Docker API – unauthenticated RCE vector"),
    2376:  ("Docker-TLS",     "alto",    "🐳", "Docker API over TLS"),
    2483:  ("Oracle-SSL",     "alto",    "🗄️",  "Oracle DB over SSL"),
    3000:  ("Dev-Server",     "alto",    "💻", "Dev server (Node/Grafana/etc)"),
    3128:  ("Squid",          "medio",   "🔀", "Squid Proxy"),
    3268:  ("LDAP-GC",        "alto",    "🗂️",  "LDAP Global Catalog"),
    3306:  ("MySQL",          "alto",    "🗄️",  "MySQL Database"),
    3389:  ("RDP",            "critico", "🖥️",  "Remote Desktop Protocol – BlueKeep vector"),
    4443:  ("HTTPS-Alt",      "baixo",   "🔒", "Alternate HTTPS"),
    4848:  ("GlassFish",      "alto",    "☕", "GlassFish Admin Console"),
    5000:  ("UPnP/Dev",       "alto",    "📡", "UPnP / Dev Server"),
    5432:  ("PostgreSQL",     "alto",    "🗄️",  "PostgreSQL Database"),
    5672:  ("RabbitMQ",       "alto",    "🐇", "RabbitMQ AMQP"),
    5900:  ("VNC",            "critico", "👁️",  "Virtual Network Computing"),
    5984:  ("CouchDB",        "alto",    "🗄️",  "CouchDB REST API"),
    5985:  ("WinRM-HTTP",     "alto",    "⚙️",  "Windows Remote Management (HTTP)"),
    5986:  ("WinRM-HTTPS",    "alto",    "⚙️",  "Windows Remote Management (HTTPS)"),
    6379:  ("Redis",          "critico", "🔴", "Redis – unauthenticated access common"),
    6443:  ("K8s-API",        "alto",    "☸️",  "Kubernetes API Server"),
    6667:  ("IRC",            "medio",   "💬", "Internet Relay Chat"),
    7000:  ("Cassandra",      "alto",    "🗄️",  "Cassandra Internode"),
    7001:  ("WebLogic",       "critico", "☕", "WebLogic Admin – deserialization vector"),
    7070:  ("RealMedia",      "medio",   "🎬", "RTSP / RealMedia"),
    7443:  ("HTTPS-Alt2",     "baixo",   "🔒", "Alternate HTTPS"),
    7474:  ("Neo4j",          "alto",    "🔵", "Neo4j Graph Database"),
    8000:  ("HTTP-Dev",       "medio",   "🌍", "HTTP Dev / Django default"),
    8080:  ("HTTP-Alt",       "baixo",   "🌍", "HTTP Alternate"),
    8086:  ("InfluxDB",       "alto",    "📊", "InfluxDB HTTP API"),
    8088:  ("HTTP-Alt2",      "baixo",   "🌍", "HTTP Alternate 2"),
    8161:  ("ActiveMQ",       "critico", "✉️",  "ActiveMQ Web Console – deserialization"),
    8443:  ("HTTPS-Alt",      "baixo",   "🔒", "HTTPS Alternate"),
    8444:  ("HTTPS-Alt3",     "baixo",   "🔒", "HTTPS Alternate 3"),
    8500:  ("Consul",         "alto",    "🔧", "HashiCorp Consul API"),
    8529:  ("ArangoDB",       "alto",    "🗄️",  "ArangoDB REST API"),
    8888:  ("Jupyter",        "critico", "📓", "Jupyter Notebook – unauthenticated RCE"),
    9000:  ("SonarQube/PHP",  "alto",    "🔍", "SonarQube / PHP-FPM"),
    9042:  ("Cassandra-CQL",  "alto",    "🗄️",  "Cassandra CQL Native"),
    9090:  ("Prometheus",     "alto",    "📊", "Prometheus Metrics"),
    9100:  ("Printer-JetDirect","alto",  "🖨️",  "HP JetDirect / Printer RawPort"),
    9200:  ("Elasticsearch",  "critico", "🔍", "Elasticsearch – data exposure"),
    9300:  ("Elasticsearch-T","alto",    "🔍", "Elasticsearch Transport"),
    9418:  ("Git",            "medio",   "📦", "Git Protocol"),
    9999:  ("Admin-Panel",    "alto",    "⚙️",  "Admin Panel / JDWP"),
    10000: ("Webmin",         "critico", "🖥️",  "Webmin Admin – CVE-2019-15107"),
    11211: ("Memcached",      "critico", "💾", "Memcached – unauthenticated + amplification"),
    15672: ("RabbitMQ-Mgmt",  "critico", "🐇", "RabbitMQ Management UI"),
    27017: ("MongoDB",        "critico", "🗄️",  "MongoDB – unauthenticated access common"),
    28017: ("MongoDB-HTTP",   "alto",    "🗄️",  "MongoDB HTTP Status Interface"),
    50000: ("SAP-ICM",        "alto",    "💼", "SAP Internet Communication Manager"),
    50070: ("HDFS",           "alto",    "🐘", "Hadoop HDFS NameNode"),
}

# ── CVE / Vulnerability hints por serviço/versão ──────────────────────
CVE_HINTS = {
    "SMB":          [("CVE-2017-0144","EternalBlue – RCE unauthenticated (WannaCry/NotPetya)","CRITICO"),
                     ("CVE-2020-0796","SMBGhost – Windows 10 RCE buffer overflow","CRITICO")],
    "RDP":          [("CVE-2019-0708","BlueKeep – pre-auth RCE no RDP","CRITICO"),
                     ("CVE-2019-1182","DejaBlue – buffer overflow pre-auth","CRITICO")],
    "Redis":        [("CVE-2022-0543","RCE via Lua sandbox escape","ALTO"),
                     ("MISCONFIG","Redis sem autenticação exposto à internet","CRITICO")],
    "MongoDB":      [("MISCONFIG","MongoDB sem autenticação – exposição de dados","CRITICO")],
    "Elasticsearch":[("MISCONFIG","Elasticsearch sem auth – leitura/escrita anônima","CRITICO"),
                     ("CVE-2015-1427","Groovy sandbox escape – RCE","ALTO")],
    "Docker":       [("MISCONFIG","Docker API exposta sem TLS – RCE e privilege escalation","CRITICO")],
    "Jupyter":      [("MISCONFIG","Jupyter sem senha – execução de código arbitrário","CRITICO")],
    "Webmin":       [("CVE-2019-15107","RCE unauthenticated em Webmin < 1.920","CRITICO")],
    "WebLogic":     [("CVE-2019-2725","Deserialization RCE sem autenticação","CRITICO"),
                     ("CVE-2020-14882","Bypass de autenticação + RCE","CRITICO")],
    "Memcached":    [("CVE-2018-1000115","Memcached UDP amplification DDoS","ALTO"),
                     ("MISCONFIG","Memcached exposto – sem autenticação","CRITICO")],
    "ActiveMQ":     [("CVE-2023-46604","RCE unauthenticated – ClassInfo deserialization","CRITICO")],
    "Telnet":       [("MISCONFIG","Telnet plaintext – credenciais expostas em trânsito","CRITICO")],
    "SNMP":         [("MISCONFIG","SNMP community 'public' – enumeração completa da rede","ALTO")],
    "VNC":          [("MISCONFIG","VNC sem autenticação – acesso visual ao sistema","CRITICO")],
    "FTP":          [("MISCONFIG","FTP anônimo habilitado – leitura/escrita pública","ALTO")],
    "NFS":          [("MISCONFIG","NFS exportado sem restrição de host","CRITICO")],
    "Zookeeper":    [("MISCONFIG","Zookeeper exposto – acesso a dados de cluster","ALTO")],
    "Consul":       [("MISCONFIG","Consul API exposta – configuração e secrets expostos","ALTO")],
    "K8s-API":      [("MISCONFIG","Kubernetes API exposta – acesso ao cluster","CRITICO")],
    "MSSQL":        [("CVE-2020-0618","SQL Server Reporting Services RCE","ALTO")],
    "Oracle":       [("CVE-2012-1675","TNS Listener Poison Attack","ALTO")],
    "SSH":          [("INFO","Verificar versão OpenSSH vs CVEs recentes","BAIXO")],
    "HTTP":         [("INFO","Checar headers de segurança (HSTS, CSP, X-Frame)","BAIXO")],
    "Prometheus":   [("MISCONFIG","Prometheus metrics expostos – vazamento de dados internos","MEDIO")],
    "CouchDB":      [("CVE-2017-12635","Admin takeover – CouchDB < 2.1","CRITICO")],
    "Influxdb":     [("MISCONFIG","InfluxDB sem autenticação – leitura de time series","ALTO")],
}

# ── IPs alvos globais ─────────────────────────────────────────────────
IPS_EXEMPLO = [
    # EUA — Tech
    ("8.8.8.8",          "Google Public DNS"),
    ("8.8.4.4",          "Google Public DNS 2"),
    ("1.1.1.1",          "Cloudflare DNS"),
    ("1.0.0.1",          "Cloudflare DNS 2"),
    ("9.9.9.9",          "Quad9 DNS / IBM"),
    ("208.67.222.222",   "OpenDNS / Cisco"),
    ("13.107.42.14",     "Microsoft Azure"),
    ("20.112.52.29",     "Microsoft Azure East US"),
    ("52.84.220.35",     "Amazon CloudFront"),
    ("54.239.28.85",     "Amazon AWS Virginia"),
    ("157.240.22.35",    "Meta / Facebook"),
    ("31.13.71.36",      "Meta / Instagram CDN"),
    ("151.101.1.140",    "Reddit / Fastly CDN"),
    ("172.217.28.206",   "Google Search"),
    ("17.57.144.1",      "Apple Inc."),
    ("104.21.30.1",      "Cloudflare CDN"),
    ("192.0.47.72",      "ICANN"),
    ("198.41.0.4",       "Verisign Root DNS a.root-servers.net"),
    ("140.82.112.4",     "GitHub"),
    # EUA — Governo / Educação
    ("161.203.1.3",      "NASA"),
    ("205.174.165.76",   "USGS"),
    ("128.83.139.158",   "Univ. of Texas"),
    ("192.35.51.30",     "MIT CSAIL"),
    # Europa
    ("91.198.174.192",   "Wikipedia / Wikimedia — Amsterdam"),
    ("77.234.41.101",    "Deutsche Telekom — Frankfurt"),
    ("195.148.127.250",  "Hetzner Cloud — Falkenstein DE"),
    ("5.45.96.220",      "OVHcloud — Roubaix FR"),
    ("194.117.200.1",    "Parlamento Europeu — Bruxelas"),
    ("212.58.224.100",   "BBC Online — Londres UK"),
    ("193.63.75.10",     "CERN — Genebra CH"),
    ("195.14.130.59",    "RIPE NCC — Amsterdam"),
    # Rússia
    ("213.180.204.3",    "Yandex Search — Moscou"),
    ("77.88.8.8",        "Yandex DNS"),
    ("93.158.134.3",     "VKontakte — São Petersburgo"),
    # China
    ("180.76.76.76",     "Baidu DNS — Beijing"),
    ("119.29.29.29",     "DNSPod / Tencent — Shenzhen"),
    ("223.5.5.5",        "Alibaba AliDNS — Hangzhou"),
    ("114.114.114.114",  "114DNS — Nanjing"),
    # Ásia / Pacífico
    ("203.112.2.4",      "JPNIC — Tokyo"),
    ("202.12.27.33",     "APNIC — Brisbane AU"),
    ("168.126.63.1",     "KT Corp DNS — Seul KR"),
    # Brasil
    ("200.160.7.186",    "NIC.br / Registro.br — São Paulo"),
    ("177.71.128.67",    "Amazon AWS São Paulo"),
    ("186.192.90.1",     "Embratel — São Paulo"),
    ("200.221.11.100",   "UOL — São Paulo"),
    ("200.147.3.143",    "Globo.com — Rio de Janeiro"),
    ("170.82.135.1",     "Claro Brasil — São Paulo"),
    # América Latina
    ("200.3.13.10",      "LACNIC — Montevideo UY"),
    ("190.216.80.1",     "Telmex — Cidade do México"),
    # África / Oriente Médio
    ("41.206.188.66",    "AFRINIC — Port Louis MU"),
    ("196.216.2.2",      "TENET — Joanesburgo ZA"),
    ("80.78.66.66",      "Turk Telekom — Ancara TR"),
    # Índia
    ("122.160.36.1",     "Airtel India — Mumbai"),
    ("180.179.0.1",      "Jio Reliance — Mumbai"),
]

# ═══════════════════════════════════════════════════════════════════════
#  DEEP PROTOCOL FINGERPRINTS — 100% dados reais
# ═══════════════════════════════════════════════════════════════════════

def proto_ftp(ip, port=21):
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            banner = s.recv(1024).decode("utf-8", errors="replace").strip()
            info["banner_raw"] = banner
            info["version"]    = banner[:200]
            s.sendall(b"FEAT\r\n")
            try:
                feat = s.recv(2048).decode("utf-8", errors="replace")
                info["features"] = feat.strip()[:500]
            except: pass
            s.sendall(b"USER anonymous\r\n")
            try:
                r1 = s.recv(512).decode("utf-8", errors="replace").strip()
                info["anonymous_response"] = r1
                if r1.startswith("331"):
                    s.sendall(b"PASS netscope@intel.local\r\n")
                    r2 = s.recv(512).decode("utf-8", errors="replace").strip()
                    info["anonymous_login"] = "ALLOWED" if r2.startswith("230") else "DENIED"
                    if info["anonymous_login"] == "ALLOWED":
                        s.sendall(b"SYST\r\n")
                        try:
                            syst = s.recv(256).decode("utf-8", errors="replace").strip()
                            info["system_type"] = syst[:100]
                        except: pass
                        s.sendall(b"PWD\r\n")
                        try:
                            pwd = s.recv(256).decode("utf-8", errors="replace").strip()
                            info["working_dir"] = pwd[:100]
                        except: pass
                else:
                    info["anonymous_login"] = "REJECTED"
            except: pass
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_ssh(ip, port=22):
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            banner = s.recv(256).decode("utf-8", errors="replace").strip()
            info["banner_raw"] = banner
            info["version"]    = banner.split("\r")[0][:120]
            m = re.search(r"SSH-[\d.]+-(.+)", banner)
            if m:
                info["software"] = m.group(1).strip()[:80]
                # Detectar vendor / OS hint a partir do software
                sw = info["software"].lower()
                if "openssh" in sw:
                    info["vendor"] = "OpenSSH"
                    ver_m = re.search(r"openssh_(\d+\.\d+)", sw)
                    if ver_m: info["openssh_version"] = ver_m.group(1)
                elif "dropbear" in sw:
                    info["vendor"] = "Dropbear SSH (embedded/IoT)"
                elif "cisco" in sw:
                    info["vendor"] = "Cisco IOS"
                elif "bitvise" in sw:
                    info["vendor"] = "Bitvise SSH Server (Windows)"
                elif "libssh" in sw:
                    info["vendor"] = "libssh"
            s.sendall(
                b"\x00\x00\x01\x4c\x05\x14" +
                b"\x00" * 16 + b"\x00\x00\x00\x00"
            )
            try:
                kex_raw = s.recv(2048)
                if len(kex_raw) > 22:
                    idx = 22
                    if idx + 4 < len(kex_raw):
                        slen = struct.unpack(">I", kex_raw[idx:idx+4])[0]
                        if slen < 500 and idx + 4 + slen < len(kex_raw):
                            kex_str = kex_raw[idx+4:idx+4+slen].decode("utf-8", errors="replace")[:300]
                            info["kex_algorithms"] = kex_str
                            # Avaliar força dos algoritmos
                            weak = []
                            if "diffie-hellman-group1" in kex_str: weak.append("DH-group1(weak)")
                            if "diffie-hellman-group14-sha1" in kex_str: weak.append("DH-group14-sha1(deprecated)")
                            if weak: info["weak_kex"] = weak
            except: pass
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_telnet(ip, port=23):
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            raw = s.recv(512)
            # Strip telnet IAC sequences
            printable = bytes(b for b in raw if 32 <= b < 127 or b in (10,13))
            info["banner_raw"] = printable.decode("utf-8", errors="replace").strip()[:300]
            info["version"]    = info["banner_raw"][:100]
            info["iac_bytes"]  = raw.hex()[:200]
            # Detectar prompt
            if any(kw in info["banner_raw"].lower() for kw in ["login","password","username","user:"]):
                info["prompt_detected"] = True
            # Cisco / RouterOS / MikroTik
            if "mikrotik" in info["banner_raw"].lower(): info["device_hint"] = "MikroTik RouterOS"
            elif "cisco" in info["banner_raw"].lower():  info["device_hint"] = "Cisco IOS"
            elif "junos" in info["banner_raw"].lower():  info["device_hint"] = "Juniper JunOS"
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_smtp(ip, port=25):
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            banner = s.recv(1024).decode("utf-8", errors="replace").strip()
            info["banner_raw"] = banner
            info["version"]    = banner[:200]
            s.sendall(b"EHLO netscope-intel.local\r\n")
            try:
                ehlo = s.recv(2048).decode("utf-8", errors="replace")
                info["ehlo_response"] = ehlo.strip()[:600]
                caps = []
                for line in ehlo.splitlines():
                    if line.startswith("250-") or line.startswith("250 "):
                        caps.append(line[4:].strip())
                info["capabilities"] = caps
                info["starttls"]  = "STARTTLS" in ehlo.upper()
                info["auth_types"] = [c for c in caps if c.upper().startswith("AUTH")]
                info["size_limit"] = next((c for c in caps if c.upper().startswith("SIZE")), "")
                # Tenta extrair hostname MTA
                m = re.search(r"250[- ](\S+)\s", ehlo)
                if m: info["mta_hostname"] = m.group(1)
            except: pass
            # VRFY para enumeração de usuários
            s.sendall(b"VRFY root\r\n")
            try:
                vrfy = s.recv(256).decode("utf-8", errors="replace").strip()
                info["vrfy_root"] = vrfy[:100]
                info["vrfy_enabled"] = not vrfy.startswith("5")
            except: pass
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_dns(ip, port=53):
    info = {}
    def dns_query(ip, port, qname, qtype=1, qclass=1):
        header = struct.pack(">HHHHHH", 0xABCD, 0x0100, 1, 0, 0, 0)
        labels = b""
        for part in qname.split("."):
            enc = part.encode()
            labels += bytes([len(enc)]) + enc
        labels += b"\x00"
        question = labels + struct.pack(">HH", qtype, qclass)
        packet = header + question
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(CONNECT_TIMEOUT)
            s.sendto(packet, (ip, port))
            data, _ = s.recvfrom(512)
            s.close()
            return data
        except: return None

    # version.bind
    resp = dns_query(ip, port, "version.bind", qtype=16, qclass=3)
    if resp and len(resp) > 12:
        try:
            ans_count = struct.unpack(">H", resp[6:8])[0]
            if ans_count > 0:
                txt = resp[resp.find(b"\xc0"):] if b"\xc0" in resp else None
                if txt and len(txt) > 13:
                    rdata_len = struct.unpack(">H", txt[10:12])[0]
                    if rdata_len > 1:
                        txt_len = txt[12]
                        version_str = txt[13:13+txt_len].decode("utf-8", errors="replace")
                        info["dns_version"] = version_str[:100]
                        info["version"] = version_str[:100]
        except: pass

    # hostname.bind
    resp2 = dns_query(ip, port, "hostname.bind", qtype=16, qclass=3)
    if resp2 and len(resp2) > 13:
        try:
            if b"\xc0" in resp2:
                txt = resp2[resp2.find(b"\xc0"):]
                if len(txt) > 13:
                    txt_len = txt[12]
                    hn = txt[13:13+txt_len].decode("utf-8", errors="replace")
                    info["dns_hostname"] = hn[:100]
        except: pass

    # Testa recursão
    resp3 = dns_query(ip, port, "google.com", qtype=1, qclass=1)
    if resp3 and len(resp3) > 12:
        flags = struct.unpack(">H", resp3[2:4])[0]
        info["recursive"] = bool(flags & 0x0080)
        ans_count = struct.unpack(">H", resp3[6:8])[0]
        info["google_answers"] = ans_count
        info["open_resolver"]  = (ans_count > 0)

    # Testa zone transfer (AXFR) — apenas tentativa, sem exfiltrar
    try:
        with socket.create_connection((ip, 53), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            # AXFR para domínio aleatório (checar se responde)
            q = b"\x00\x1d" + struct.pack(">HHHHHH",0xABCD,0x0000,1,0,0,0)
            q += b"\x07example\x03com\x00" + struct.pack(">HH",252,1)
            s.sendall(q)
            axfr = s.recv(128)
            info["axfr_response"] = axfr.hex()[:80]
    except: pass

    return info

def proto_snmp(ip, port=161):
    """SNMP v1/v2c: testa community strings públicas, extrai sysDescr."""
    info = {}
    # SNMPv2c GetRequest para sysDescr (OID 1.3.6.1.2.1.1.1.0)
    # PDU pré-construído com community "public"
    def build_snmp_get(community=b"public"):
        oid = b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00"  # sysDescr
        var_bind = b"\x30\x0c" + oid + b"\x05\x00"
        var_bind_list = b"\x30" + bytes([len(var_bind)]) + var_bind
        get_pdu = b"\xa0" + bytes([4+4+4+len(var_bind_list)]) + \
                  b"\x02\x01\x01" + b"\x02\x01\x00" + b"\x02\x01\x00" + var_bind_list
        comm = b"\x04" + bytes([len(community)]) + community
        msg_body = b"\x02\x01\x01" + comm + get_pdu  # version=2c=1
        msg = b"\x30" + bytes([len(msg_body)]) + msg_body
        return msg

    communities = [b"public", b"private", b"community", b"snmp", b"default"]
    for comm in communities:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(CONNECT_TIMEOUT)
            s.sendto(build_snmp_get(comm), (ip, port))
            data, _ = s.recvfrom(1024)
            s.close()
            if data and len(data) > 10:
                info["banner_raw"]    = data.hex()[:300]
                info["community_hit"] = comm.decode()
                info["version"]       = f"SNMP – community '{comm.decode()}' accepted"
                # Extrai string da resposta (busca printable bytes)
                printable = bytes(b for b in data if 32 <= b < 127)
                info["sys_descr_raw"] = printable.decode("utf-8", errors="replace")[:300]
                break
        except: pass
    return info

def proto_http(ip, port=80, tls=False):
    info = {}
    scheme = "https" if tls else "http"
    ctx = None
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
    try:
        req = Request(
            f"{scheme}://{ip}:{port}/",
            headers={
                "User-Agent":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "Accept":          "text/html,application/xhtml+xml,*/*;q=0.9",
                "Accept-Language": "en-US,en;q=0.9",
                "Connection":      "close",
            }
        )
        resp = urlopen(req, timeout=HTTP_TIMEOUT, context=ctx)
        info["http_status"]     = resp.status
        info["http_status_msg"] = resp.msg
        headers_dict = {}
        for k, v in resp.headers.items():
            headers_dict[k.lower()] = v[:300]
        info["headers"]        = headers_dict
        info["server"]         = headers_dict.get("server", "")
        info["x_powered_by"]   = headers_dict.get("x-powered-by", "")
        info["content_type"]   = headers_dict.get("content-type", "")
        info["x_frame"]        = headers_dict.get("x-frame-options", "")
        info["hsts"]           = headers_dict.get("strict-transport-security", "")
        info["csp"]            = headers_dict.get("content-security-policy", "")[:200]
        info["via"]            = headers_dict.get("via", "")
        info["cf_ray"]         = headers_dict.get("cf-ray", "")
        info["x_cache"]        = headers_dict.get("x-cache", "")
        info["redirect_url"]   = headers_dict.get("location", "")
        info["cors"]           = headers_dict.get("access-control-allow-origin", "")
        # Body analysis
        body = resp.read(32768)
        info["http_title"]     = _extract_title(body)
        info["technologies"]   = _detect_techs(body, headers_dict)
        info["page_size"]      = len(body)
        info["links_found"]    = _count_links(body)
        info["forms_found"]    = len(re.findall(rb'<form[\s>]', body, re.IGNORECASE))
        info["emails_found"]   = list(set(re.findall(rb'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', body)))[:5]
        info["emails_found"]   = [e.decode("utf-8", errors="replace") for e in info["emails_found"]]
        # Security header analysis
        missing_headers = []
        if not info["hsts"]:           missing_headers.append("HSTS")
        if not info["csp"]:            missing_headers.append("CSP")
        if not info["x_frame"]:        missing_headers.append("X-Frame-Options")
        if not headers_dict.get("x-content-type-options"): missing_headers.append("X-Content-Type-Options")
        if not headers_dict.get("referrer-policy"):        missing_headers.append("Referrer-Policy")
        info["missing_security_headers"] = missing_headers
        # Paths de interesse
        info["robots_hint"] = _fetch_robots(ip, port, tls, ctx)
    except HTTPError as he:
        info["http_status"]     = he.code
        info["http_status_msg"] = he.reason
        info["headers"]         = dict(he.headers)
        info["server"]          = he.headers.get("server", "")
    except Exception as ex:
        info["error"] = str(ex)[:150]
    return info

def _fetch_robots(ip, port, tls, ctx):
    """Tenta buscar /robots.txt para extrair paths sensíveis."""
    try:
        scheme = "https" if tls else "http"
        req = Request(f"{scheme}://{ip}:{port}/robots.txt",
                      headers={"User-Agent": "Mozilla/5.0"})
        resp = urlopen(req, timeout=3, context=ctx)
        body = resp.read(4096).decode("utf-8", errors="replace")
        disallowed = re.findall(r"Disallow:\s*(.+)", body)
        return disallowed[:10] if disallowed else []
    except:
        return []

def _extract_title(body):
    try:
        t = body.decode("utf-8", errors="replace")
        i = t.lower().find("<title>"); j = t.lower().find("</title>")
        if 0 <= i < j: return re.sub(r'\s+', ' ', t[i+7:j][:150]).strip()
    except: pass
    return ""

def _detect_techs(body, headers):
    techs = []
    body_str = ""
    try: body_str = body.decode("utf-8", errors="replace").lower()
    except: pass
    checks = [
        ("wordpress",         None,             "WordPress"),
        ("wp-content",        None,             "WordPress"),
        ("joomla",            None,             "Joomla"),
        ("drupal",            None,             "Drupal"),
        ("laravel",           None,             "Laravel"),
        ("django",            None,             "Django"),
        ("flask",             None,             "Flask"),
        ("fastapi",           None,             "FastAPI"),
        ("rails",             None,             "Ruby on Rails"),
        ("react",             None,             "React"),
        ("angular",           None,             "Angular"),
        ("vue.js",            None,             "Vue.js"),
        ("next.js",           None,             "Next.js"),
        ("svelte",            None,             "Svelte"),
        ("apache",            "server",         "Apache"),
        ("nginx",             "server",         "Nginx"),
        ("iis",               "server",         "IIS"),
        ("cloudflare",        "server",         "Cloudflare"),
        ("litespeed",         "server",         "LiteSpeed"),
        ("gunicorn",          "server",         "Gunicorn"),
        ("php",               "x-powered-by",   "PHP"),
        ("asp.net",           "x-powered-by",   "ASP.NET"),
        ("express",           "x-powered-by",   "Express.js"),
        ("bootstrap",         None,             "Bootstrap"),
        ("jquery",            None,             "jQuery"),
        ("google-analytics",  None,             "Google Analytics"),
        ("gtm",               None,             "Google Tag Manager"),
        ("cloudfront",        "via",            "CloudFront"),
        ("varnish",           "via",            "Varnish"),
        ("x-amz",             None,             "AWS"),
        ("grafana",           None,             "Grafana"),
        ("kibana",            None,             "Kibana"),
        ("prometheus",        None,             "Prometheus"),
        ("jenkins",           None,             "Jenkins"),
        ("gitlab",            None,             "GitLab"),
        ("phpmyadmin",        None,             "phpMyAdmin"),
        ("adminer",           None,             "Adminer"),
        ("swagger",           None,             "Swagger/OpenAPI"),
        ("strapi",            None,             "Strapi CMS"),
        ("nextcloud",         None,             "Nextcloud"),
    ]
    for pat, hdr, name in checks:
        if hdr:
            val = headers.get(hdr, "").lower()
            if pat in val and name not in techs: techs.append(name)
        else:
            if pat in body_str and name not in techs: techs.append(name)
    return techs[:20]

def _count_links(body):
    try: return len(re.findall(rb'<a\s+[^>]*href=', body, re.IGNORECASE))
    except: return 0

def proto_tls(ip, port):
    info = {}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=ip) as tls:
                cert   = tls.getpeercert()
                cipher = tls.cipher()
                info["tls_version"] = tls.version()
                if cipher:
                    info["cipher_name"]     = cipher[0]
                    info["cipher_protocol"] = cipher[1]
                    info["cipher_bits"]     = cipher[2]
                    # Avaliar força
                    weak_ciphers = ["RC4","DES","3DES","NULL","EXPORT","ANON","MD5"]
                    info["cipher_weak"] = any(w in (cipher[0] or "").upper() for w in weak_ciphers)
                if cert:
                    subj = dict(x[0] for x in cert.get("subject", []))
                    issr = dict(x[0] for x in cert.get("issuer",  []))
                    info["cert_cn"]         = subj.get("commonName", "")[:120]
                    info["cert_org"]        = subj.get("organizationName", "")[:120]
                    info["cert_country"]    = subj.get("countryName", "")
                    info["cert_locality"]   = subj.get("localityName", "")
                    info["cert_state"]      = subj.get("stateOrProvinceName", "")
                    info["issuer_cn"]       = issr.get("commonName", "")[:120]
                    info["issuer_org"]      = issr.get("organizationName", "")[:120]
                    info["issuer_country"]  = issr.get("countryName", "")
                    info["cert_not_before"] = cert.get("notBefore", "")
                    info["cert_not_after"]  = cert.get("notAfter",  "")
                    info["cert_serial"]     = str(cert.get("serialNumber", ""))
                    info["cert_version"]    = cert.get("version", "")
                    sans = [v for t,v in cert.get("subjectAltName", []) if t == "DNS"]
                    info["cert_sans"]       = sans[:20]
                    info["cert_sans_count"] = len(cert.get("subjectAltName", []))
                    # Checar expiração
                    try:
                        exp = datetime.strptime(info["cert_not_after"], "%b %d %H:%M:%S %Y %Z")
                        days_left = (exp - datetime.utcnow()).days
                        info["cert_days_left"] = days_left
                        info["cert_expired"]   = days_left < 0
                        info["cert_expiring"]  = 0 <= days_left <= 30
                    except: pass
                    # Self-signed detection
                    info["cert_self_signed"] = (info["cert_cn"] == info["issuer_cn"])
                    # Deprecated TLS
                    info["tls_deprecated"] = info.get("tls_version","") in ("TLSv1","TLSv1.1","SSLv3")
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_pop3(ip, port=110, tls=False):
    info = {}
    try:
        s = socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=ip)
        s.settimeout(BANNER_TIMEOUT)
        banner = s.recv(512).decode("utf-8", errors="replace").strip()
        info["banner_raw"] = banner
        info["version"]    = banner[:150]
        s.sendall(b"CAPA\r\n")
        try:
            capa = s.recv(1024).decode("utf-8", errors="replace")
            info["capabilities"] = capa.strip()[:400]
        except: pass
        s.close()
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_imap(ip, port=143, tls=False):
    info = {}
    try:
        s = socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=ip)
        s.settimeout(BANNER_TIMEOUT)
        banner = s.recv(512).decode("utf-8", errors="replace").strip()
        info["banner_raw"] = banner
        info["version"]    = banner[:150]
        s.sendall(b"a001 CAPABILITY\r\n")
        try:
            cap = s.recv(1024).decode("utf-8", errors="replace")
            info["capabilities"] = cap.strip()[:400]
        except: pass
        s.close()
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_ldap(ip, port=389):
    """LDAP: tentativa de bind anônimo, extrai namingContexts."""
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            # LDAPMessage: BindRequest anonymous
            bind_req = (
                b"\x30\x0c"          # SEQUENCE
                b"\x02\x01\x01"      # messageID = 1
                b"\x60\x07"          # BindRequest
                b"\x02\x01\x03"      # version = 3
                b"\x04\x00"          # name = ""
                b"\x80\x00"          # simple auth = ""
            )
            s.sendall(bind_req)
            resp = s.recv(512)
            info["banner_raw"] = resp.hex()[:200]
            if resp and b"\x61" in resp:  # BindResponse tag
                info["anonymous_bind"] = "SUCCESS" if b"\x0a\x01\x00" in resp else "FAILED"
                info["version"] = "LDAP – anonymous bind " + info["anonymous_bind"]
            # RootDSE query
            rootdse = (
                b"\x30\x26\x02\x01\x02\x63\x21\x04\x00"  # baseObject=""
                b"\x0a\x01\x00"  # scope=base
                b"\x0a\x01\x00"  # derefAliases=never
                b"\x02\x01\x00"  # sizeLimit=0
                b"\x02\x01\x00"  # timeLimit=0
                b"\x01\x01\x00"  # typesOnly=false
                b"\x87\x0b"      # filter: present="objectClass"
                b"objectClass"
                b"\x30\x05\x04\x03\x00\x01\x00"  # attrs
            )
            s.sendall(rootdse)
            try:
                rds = s.recv(4096).decode("utf-8", errors="replace")
                # Extrai strings de naming contexts
                contexts = re.findall(r"DC=[A-Za-z0-9\-]+(?:,DC=[A-Za-z0-9\-]+)+", rds)
                if contexts: info["naming_contexts"] = list(set(contexts))[:5]
            except: pass
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_mysql(ip, port=3306):
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            data = s.recv(1024)
            if len(data) > 5:
                payload = data[4:]
                if payload[0:1] == b'\x0a':
                    null_pos = payload.find(b'\x00', 1)
                    if null_pos > 0:
                        version = payload[1:null_pos].decode("utf-8", errors="replace")
                        info["version"]    = version[:80]
                        info["banner_raw"] = f"MySQL {version}"
                        if null_pos + 5 < len(payload):
                            thread_id = struct.unpack("<I", payload[null_pos+1:null_pos+5])[0]
                            info["thread_id"] = thread_id
                        if null_pos + 13 < len(payload):
                            caps = struct.unpack("<H", payload[null_pos+13:null_pos+15])[0]
                            info["ssl_supported"]     = bool(caps & 0x0800)
                            info["compress_supported"]= bool(caps & 0x0020)
                        # Detectar versão para CVE hints
                        ver_m = re.search(r"(\d+\.\d+\.\d+)", version)
                        if ver_m: info["version_parsed"] = ver_m.group(1)
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_postgres(ip, port=5432):
    """PostgreSQL: startup message, extrai versão do error response."""
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            # Startup message (protocol 3.0) com user=postgres, database=postgres
            params = b"user\x00postgres\x00database\x00postgres\x00\x00"
            msg_len = 4 + 4 + len(params)
            startup = struct.pack(">II", msg_len, 0x00030000) + params
            s.sendall(startup)
            resp = s.recv(4096)
            info["banner_raw"] = resp.hex()[:300]
            # Extrai version do error response ou AuthOK
            text = resp.decode("utf-8", errors="replace")
            ver_m = re.search(r"PostgreSQL (\d+\.\d+[\.\d]*)", text)
            if ver_m:
                info["version"] = f"PostgreSQL {ver_m.group(1)}"
            # Auth type
            if resp and resp[0:1] == b'R':
                auth_type = struct.unpack(">I", resp[5:9])[0] if len(resp) >= 9 else -1
                auth_map = {0:"OK",2:"Kerberos5",3:"CleartextPassword",
                            5:"MD5Password",6:"SCMCredential",7:"GSS",
                            9:"SSPI",10:"SASL"}
                info["auth_method"] = auth_map.get(auth_type, f"type-{auth_type}")
                if auth_type == 0:
                    info["auth_required"] = False
                    info["unauthenticated_access"] = True
            elif resp and resp[0:1] == b'E':
                info["auth_method"] = "Requires auth (error on startup)"
                info["auth_required"] = True
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_redis(ip, port=6379):
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            s.sendall(b"*1\r\n$4\r\nINFO\r\n")
            raw = s.recv(8192).decode("utf-8", errors="replace")
            info["banner_raw"] = raw[:2000]
            for line in raw.splitlines():
                if ':' in line and not line.startswith('#'):
                    k, _, v = line.partition(':')
                    k = k.strip(); v = v.strip()
                    if k in ("redis_version","os","arch_bits","tcp_port",
                              "uptime_in_seconds","uptime_in_days","used_memory_human",
                              "maxmemory_human","connected_clients","total_commands_processed",
                              "keyspace_hits","keyspace_misses","role","redis_mode",
                              "executable","config_file","hz","aof_enabled",
                              "rdb_bgsave_in_progress","loading","mem_allocator"):
                        info[k] = v[:100]
            info["version"] = info.get("redis_version", "")
            info["auth_required"] = False  # default assumption if INFO succeeded
            # Tenta CONFIG GET bind
            s.sendall(b"*3\r\n$6\r\nCONFIG\r\n$3\r\nGET\r\n$4\r\nbind\r\n")
            try:
                cfg = s.recv(1024).decode("utf-8", errors="replace")
                info["config_bind"] = cfg[:200]
            except: pass
            # Tenta DBSIZE
            s.sendall(b"*1\r\n$6\r\nDBSIZE\r\n")
            try:
                dbsize = s.recv(64).decode("utf-8", errors="replace").strip()
                if dbsize.startswith(":"): info["db_keys"] = dbsize[1:]
            except: pass
    except Exception as ex:
        info["error"] = str(ex)[:100]
        if "NOAUTH" in str(ex) or "Authentication required" in str(ex):
            info["auth_required"] = True
    return info

def proto_elasticsearch(ip, port=9200):
    info = {}
    try:
        req = Request(f"http://{ip}:{port}/", headers={"User-Agent": "Mozilla/5.0"})
        resp = urlopen(req, timeout=HTTP_TIMEOUT)
        body = resp.read(4096)
        data = json.loads(body)
        info["banner_raw"]   = body.decode("utf-8", errors="replace")[:500]
        info["version"]      = data.get("version", {}).get("number", "")
        info["cluster_name"] = data.get("cluster_name", "")
        info["node_name"]    = data.get("name", "")
        info["tagline"]      = data.get("tagline", "")
        info["lucene_ver"]   = data.get("version", {}).get("lucene_version", "")
        # Tenta listar índices
        try:
            req2 = Request(f"http://{ip}:{port}/_cat/indices?v&h=index,docs.count,store.size",
                           headers={"User-Agent": "Mozilla/5.0"})
            resp2 = urlopen(req2, timeout=4)
            indices_raw = resp2.read(4096).decode("utf-8", errors="replace")
            indices = [line.split()[0] for line in indices_raw.strip().splitlines()[1:] if line.strip()]
            info["exposed_indices"] = indices[:15]
            info["indices_count"]   = len(indices)
        except: pass
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_mongodb(ip, port=27017):
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            query_body = b"\x00" * 4 + b"admin.$cmd\x00" + b"\x00" * 8 + \
                         b"\x13\x00\x00\x00" + b"\x10isMaster\x00\x01\x00\x00\x00\x00"
            msg_len = 16 + len(query_body)
            header = struct.pack("<iiii", msg_len, 1, 0, 2004)
            s.sendall(header + query_body)
            resp = s.recv(4096)
            info["banner_raw"] = resp.hex()[:300]
            text = resp.decode("utf-8", errors="replace")
            m = re.search(r'"maxWireVersion":\s*(\d+)', text)
            if m: info["max_wire_version"] = m.group(1)
            m2 = re.search(r'"ismaster"\s*:\s*(true|false)', text)
            if m2: info["is_master"] = m2.group(1)
            # Tenta listar databases
            list_dbs_body = b"\x00"*4 + b"admin.$cmd\x00" + b"\x00"*8 + \
                            b"\x15\x00\x00\x00" + b"\x10listDatabases\x00\x01\x00\x00\x00\x00"
            msg_len2 = 16 + len(list_dbs_body)
            header2 = struct.pack("<iiii", msg_len2, 2, 0, 2004)
            s.sendall(header2 + list_dbs_body)
            resp2 = s.recv(8192)
            text2 = resp2.decode("utf-8", errors="replace")
            dbs = re.findall(r'"name"\s*:\s*"([^"]+)"', text2)
            if dbs:
                info["databases"] = dbs[:10]
                info["unauthenticated_access"] = True
                info["version"] = f"MongoDB – {len(dbs)} databases accessible"
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_rdp(ip, port=3389):
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            pkt = bytes([
                0x03,0x00,0x00,0x13, 0x0e,0xe0,0x00,0x00,
                0x00,0x00,0x00,0x01, 0x00,0x08,0x00,0x00,
                0x00,0x00,0x00
            ])
            s.sendall(pkt)
            resp = s.recv(256)
            info["banner_raw"]     = resp.hex()[:200]
            info["version"]        = "RDP – Connection Response received"
            info["responds"]       = True
            if len(resp) > 11:
                protocol_flags = resp[11] if len(resp) > 11 else 0
                info["protocol_flags"] = hex(protocol_flags)
                # Bit 0: standard RDP, Bit 1: TLS, Bit 2: CredSSP/NLA
                if protocol_flags & 0x02: info["tls_support"] = True
                if protocol_flags & 0x08: info["nla_required"] = True
            # Tenta TLS handshake para checar cert
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as raw2:
                    with ctx.wrap_socket(raw2, server_hostname=ip) as tls:
                        cert = tls.getpeercert()
                        if cert:
                            subj = dict(x[0] for x in cert.get("subject", []))
                            info["rdp_cert_cn"] = subj.get("commonName","")[:80]
            except: pass
    except Exception as ex:
        info["error"]    = str(ex)[:100]
        info["responds"] = False
    return info

def proto_vnc(ip, port=5900):
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            banner = s.recv(64).decode("utf-8", errors="replace").strip()
            info["banner_raw"] = banner
            info["version"]    = banner
            s.sendall((banner[:12] + "\n").encode())
            sec_resp = s.recv(64)
            if sec_resp:
                n_types = sec_resp[0] if sec_resp else 0
                if n_types > 0 and len(sec_resp) > n_types:
                    sec_types = list(sec_resp[1:n_types+1])
                    sec_map = {1:"None (no auth!)",2:"VNC auth",5:"RA2",6:"RA2ne",
                               16:"Tight",17:"Ultra",18:"TLS",19:"VeNCrypt"}
                    info["security_types"] = [sec_map.get(t, f"type-{t}") for t in sec_types]
                    info["no_auth"] = (1 in sec_types)
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_smb(ip, port=445):
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            smb_neg = (
                b"\x00\x00\x00\x85\xff\x53\x4d\x42\x72"
                b"\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                b"\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                b"\x00\x00\x00\x00\x00\x00\x62\x00\x02"
                b"NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00"
            )
            s.sendall(smb_neg)
            resp = s.recv(1024)
            info["banner_raw"] = resp.hex()[:300]
            if len(resp) > 8:
                if resp[4:8] == b'\xffSMB':
                    info["version"] = "SMBv1"
                    info["smb1"]    = True
                    info["smb1_vulnerable"] = True  # SMBv1 = EternalBlue vector
                elif resp[4:8] == b'\xfeSMB':
                    info["smb1"] = False
                    if len(resp) > 72:
                        dialect = struct.unpack("<H", resp[72:74])[0]
                        dialects = {0x0202:"SMB 2.0.2",0x0210:"SMB 2.1",
                                    0x0300:"SMB 3.0",0x0302:"SMB 3.0.2",0x0311:"SMB 3.1.1"}
                        info["dialect"] = dialects.get(dialect, f"0x{dialect:04x}")
                        info["version"] = info["dialect"]
                    # Tenta extrair campos do negotiate response
                    if len(resp) > 76:
                        caps = struct.unpack("<I", resp[76:80])[0] if len(resp) > 80 else 0
                        info["smb_caps"] = hex(caps)
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_memcached(ip, port=11211):
    """Memcached: stats command, versão, itens, bytes."""
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            s.sendall(b"stats\r\n")
            raw = s.recv(4096).decode("utf-8", errors="replace")
            info["banner_raw"] = raw[:2000]
            for line in raw.splitlines():
                if line.startswith("STAT "):
                    parts = line.split()
                    if len(parts) == 3:
                        key, val = parts[1], parts[2]
                        if key in ("version","uptime","curr_items","total_items",
                                   "bytes","curr_connections","total_connections",
                                   "cmd_get","cmd_set","get_hits","get_misses","limit_maxbytes"):
                            info[key] = val[:50]
            info["version"]                = info.get("version","")
            info["unauthenticated_access"] = True  # memcached has no auth by default
            info["items_count"]            = info.get("curr_items","")
            info["memory_used"]            = info.get("bytes","")
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_docker(ip, port=2375):
    """Docker API exposta: version, containers list."""
    info = {}
    try:
        req = Request(f"http://{ip}:{port}/version", headers={"User-Agent":"Mozilla/5.0"})
        resp = urlopen(req, timeout=HTTP_TIMEOUT)
        body = resp.read(4096)
        data = json.loads(body)
        info["banner_raw"]       = body.decode("utf-8", errors="replace")[:500]
        info["version"]          = data.get("Version","")
        info["api_version"]      = data.get("ApiVersion","")
        info["os"]               = data.get("Os","")
        info["arch"]             = data.get("Arch","")
        info["kernel_version"]   = data.get("KernelVersion","")
        info["unauthenticated_access"] = True
        # Lista containers
        try:
            req2 = Request(f"http://{ip}:{port}/containers/json?all=1",
                           headers={"User-Agent":"Mozilla/5.0"})
            resp2 = urlopen(req2, timeout=4)
            containers = json.loads(resp2.read(8192))
            info["containers"] = [c.get("Names",[""])[0] for c in containers[:8]]
            info["container_count"] = len(containers)
        except: pass
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def proto_zookeeper(ip, port=2181):
    """Zookeeper: stat/envi/dump commands."""
    info = {}
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            s.sendall(b"stat")
            raw = s.recv(4096).decode("utf-8", errors="replace")
            info["banner_raw"] = raw[:1000]
            for line in raw.splitlines():
                if "Zookeeper version" in line:
                    info["version"] = line.strip()[:120]
                elif "Mode:" in line:
                    info["mode"] = line.strip()[:50]
                elif "Connections:" in line:
                    info["connections"] = line.strip()[:50]
                elif "Nodes:" in line:
                    info["nodes"] = line.strip()[:50]
            info["unauthenticated_access"] = True
    except Exception as ex:
        info["error"] = str(ex)[:100]
    return info

def generic_banner(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)
            s.sendall(b"\r\n")
            raw = s.recv(2048)
            text = " ".join(raw.decode("utf-8", errors="replace").strip().splitlines())[:400]
            return {"banner_raw": text, "version": text[:80]}
    except Exception as ex:
        return {"error": str(ex)[:100]}

def fingerprint_port(ip, port):
    handlers = {
        21:    proto_ftp,
        22:    proto_ssh,
        23:    proto_telnet,
        25:    proto_smtp,
        53:    lambda i,p: proto_dns(i,p),
        80:    lambda i,p: proto_http(i,p,tls=False),
        110:   lambda i,p: proto_pop3(i,p,tls=False),
        143:   lambda i,p: proto_imap(i,p,tls=False),
        161:   lambda i,p: proto_snmp(i,p),
        389:   lambda i,p: proto_ldap(i,p),
        443:   lambda i,p: {**proto_http(i,p,tls=True), **proto_tls(i,p)},
        445:   proto_smb,
        465:   lambda i,p: {**proto_smtp(i,25), **proto_tls(i,p)},
        587:   proto_smtp,
        636:   lambda i,p: {**proto_ldap(i,389), **proto_tls(i,p)},
        993:   lambda i,p: {**proto_imap(i,p,tls=True), **proto_tls(i,p)},
        995:   lambda i,p: {**proto_pop3(i,p,tls=True), **proto_tls(i,p)},
        2181:  proto_zookeeper,
        2222:  proto_ssh,
        2375:  proto_docker,
        2376:  lambda i,p: {**proto_docker(i,2375), **proto_tls(i,p)},
        3306:  proto_mysql,
        3389:  proto_rdp,
        5432:  proto_postgres,
        5900:  proto_vnc,
        6379:  proto_redis,
        8080:  lambda i,p: proto_http(i,p,tls=False),
        8086:  lambda i,p: proto_http(i,p,tls=False),
        8088:  lambda i,p: proto_http(i,p,tls=False),
        8443:  lambda i,p: {**proto_http(i,p,tls=True), **proto_tls(i,p)},
        9000:  lambda i,p: proto_http(i,p,tls=False),
        9090:  lambda i,p: proto_http(i,p,tls=False),
        9200:  proto_elasticsearch,
        10000: lambda i,p: proto_http(i,p,tls=True),
        11211: proto_memcached,
        15672: lambda i,p: proto_http(i,p,tls=False),
        27017: proto_mongodb,
        28017: lambda i,p: proto_http(i,p,tls=False),
        50070: lambda i,p: proto_http(i,p,tls=False),
    }
    handler = handlers.get(port, generic_banner)
    try:
        return handler(ip, port)
    except Exception as ex:
        return {"error": str(ex)[:100]}

# ── OSINT Enrichment ──────────────────────────────────────────────────
_whois_cache = {}
_whois_lock  = threading.Lock()

def enrich_whois(ip):
    """Busca WHOIS/BGP via ipinfo.io (free tier, sem key necessária)."""
    with _whois_lock:
        if ip in _whois_cache:
            return _whois_cache[ip]
    result = {}
    if not _REQUESTS_OK:
        return result
    try:
        import requests as _rq
        r = _rq.get(f"https://ipinfo.io/{ip}/json", timeout=4,
                    headers={"User-Agent": "netscope-intel/5.0"})
        if r.status_code == 200:
            data = r.json()
            result["whois_org"]      = data.get("org","")[:100]
            result["whois_hostname"] = data.get("hostname","")[:100]
            result["whois_region"]   = data.get("region","")[:80]
            result["whois_postal"]   = data.get("postal","")[:20]
            result["whois_timezone"] = data.get("timezone","")[:50]
            result["whois_anycast"]  = data.get("anycast",False)
            result["whois_bogon"]    = data.get("bogon",False)
            result["whois_company"]  = data.get("company",{}).get("name","")[:100] if isinstance(data.get("company"),dict) else ""
            result["whois_abuse"]    = data.get("abuse",{}).get("email","")[:80] if isinstance(data.get("abuse"),dict) else ""
    except: pass
    with _whois_lock:
        _whois_cache[ip] = result
    return result

# ── Geolocalização ────────────────────────────────────────────────────
def geolocate(ip, reader):
    try:
        r = reader.city(ip)
        isp = asn = tz = ""
        try: isp = r.traits.autonomous_system_organization or ""
        except: pass
        try: asn = str(r.traits.autonomous_system_number or "")
        except: pass
        try: tz  = r.location.time_zone or ""
        except: pass
        return {
            "latitude":  r.location.latitude,
            "longitude": r.location.longitude,
            "pais":      r.country.name     or "Desconhecido",
            "pais_iso":  r.country.iso_code or "??",
            "regiao":    r.subdivisions[0].name if r.subdivisions else "",
            "cidade":    r.city.name        or "Desconhecido",
            "cep":       r.postal.code      or "",
            "isp":       isp[:100],
            "asn":       asn,
            "timezone":  tz,
        }
    except Exception:
        return {"latitude":None,"longitude":None,"pais":"Desconhecido","pais_iso":"??",
                "regiao":"","cidade":"Desconhecido","cep":"","isp":"","asn":"","timezone":""}

def reverse_dns(ip):
    try: return socket.gethostbyaddr(ip)[0][:120]
    except: return ""

def detect_os(ip):
    """OS Detection via TTL analysis (ping)."""
    try:
        import subprocess
        # Windows
        r = subprocess.run(["ping","-n","1","-w","1500",ip],
                           capture_output=True, text=True, timeout=4)
        output = r.stdout
        if not output or "TTL=" not in output.upper():
            # Linux/Mac
            r = subprocess.run(["ping","-c","1","-W","2",ip],
                               capture_output=True, text=True, timeout=4)
            output = r.stdout
        for line in output.splitlines():
            if "TTL=" in line.upper():
                ttl_match = re.search(r"TTL=(\d+)", line.upper())
                if ttl_match:
                    ttl = int(ttl_match.group(1))
                    if   ttl <= 64:  return f"Linux/Unix (TTL={ttl})"
                    elif ttl <= 128: return f"Windows (TTL={ttl})"
                    elif ttl <= 255: return f"Network Device/Cisco (TTL={ttl})"
                    else:            return f"Unknown (TTL={ttl})"
    except: pass
    return ""

# ── Risk Scoring ──────────────────────────────────────────────────────
RISK_SCORE = {"critico": 40, "alto": 20, "medio": 8, "baixo": 2}

def compute_host_risk(results):
    """Calcula score de risco 0-100 para o host."""
    score = 0
    for r in results:
        score += RISK_SCORE.get(r.get("risco","baixo"), 2)
        fp = r.get("_fp_raw", {})
        if fp.get("unauthenticated_access"):  score += 30
        if fp.get("anonymous_login") == "ALLOWED": score += 20
        if fp.get("no_auth"):                 score += 35
        if fp.get("smb1_vulnerable"):         score += 30
        if fp.get("tls_deprecated"):          score += 10
        if fp.get("cert_expired"):            score += 5
        if fp.get("cipher_weak"):             score += 10
    return min(100, score)

def get_cve_hints(service, fp_data):
    """Retorna lista de CVE hints aplicáveis ao serviço."""
    hints = CVE_HINTS.get(service, [])
    result = []
    for cve_id, description, severity in hints:
        # Só mostra misconfig se realmente detectado
        if cve_id == "MISCONFIG":
            if fp_data.get("unauthenticated_access") or \
               fp_data.get("anonymous_login") == "ALLOWED" or \
               fp_data.get("no_auth"):
                result.append({"id": cve_id, "desc": description, "severity": severity})
        elif cve_id == "INFO":
            result.append({"id": cve_id, "desc": description, "severity": severity})
        else:
            result.append({"id": cve_id, "desc": description, "severity": severity})
    return result

# ── Estado compartilhado ──────────────────────────────────────────────
scan_state = {
    "running":False,"total":0,"done":0,"found":0,
    "start_time":None,"current_ip":"",
    "log":[],"devices":[],"notifs":[],"hosts":[],
}
state_lock = threading.Lock()
notif_done = set()

NOTIF_RULES = [
    (5,  "🎯 5 portas abertas encontradas!"),
    (10, "🔥 10 portas abertas!"),
    (25, "💥 25 portas abertas!"),
    (50, "🚨 50 portas abertas!"),
    (100,"☠️  100 portas abertas – alert nível CRÍTICO"),
]

def check_notifs(found):
    for thr, msg in NOTIF_RULES:
        if found >= thr and thr not in notif_done:
            notif_done.add(thr)
            with state_lock:
                scan_state["notifs"].append({
                    "msg":msg,"ts":datetime.now().strftime("%H:%M:%S"),"found":found
                })

def flush_json():
    with state_lock:
        data = {
            "running":    scan_state["running"],
            "total":      scan_state["total"],
            "done":       scan_state["done"],
            "found":      scan_state["found"],
            "current_ip": scan_state["current_ip"],
            "elapsed":    round(time.time()-scan_state["start_time"],1) if scan_state["start_time"] else 0,
            "log":        scan_state["log"][-150:],
            "devices":    scan_state["devices"],
            "hosts":      scan_state["hosts"],
            "notifs":     scan_state["notifs"][-60:],
        }
    try:
        with open(JSON_OUTPUT,"w",encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, default=str)
    except: pass

# ── Scanner principal ─────────────────────────────────────────────────
def scan_port_open(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT): return True
    except: return False

def scan_ip(ip, geo_reader, label=""):
    with state_lock:
        scan_state["current_ip"] = f"{ip}  {label}".strip()
    print(f"\n  ⟶ {ip}" + (f"  ({label})" if label else ""))

    # PTR, OS e WHOIS em paralelo
    ptr_r = [""]; os_r = [""]; whois_r = [{}]
    def _ptr():   ptr_r[0]   = reverse_dns(ip)
    def _os():    os_r[0]    = detect_os(ip)
    def _whois(): whois_r[0] = enrich_whois(ip)
    t1 = threading.Thread(target=_ptr,   daemon=True)
    t2 = threading.Thread(target=_os,    daemon=True)
    t3 = threading.Thread(target=_whois, daemon=True)
    t1.start(); t2.start(); t3.start()

    # Scan de portas (paralelo)
    open_ports = []
    with ThreadPoolExecutor(max_workers=40) as px:
        futs = {px.submit(scan_port_open, ip, p): p for p in TARGET_PORTS}
        for fut in as_completed(futs):
            if fut.result(): open_ports.append(futs[fut])

    t1.join(timeout=5); t2.join(timeout=5); t3.join(timeout=6)
    ptr, os_hint, whois = ptr_r[0], os_r[0], whois_r[0]
    geo = geolocate(ip, geo_reader) if geo_reader else {
        "latitude":None,"longitude":None,"pais":"—","pais_iso":"??",
        "regiao":"","cidade":"—","cep":"","isp":"","asn":"","timezone":""}

    results = []
    for port in sorted(open_ports):
        service, risk, icon, desc = PORT_META.get(port, ("Unknown","baixo","❓","Unknown service"))
        print(f"    [+] :{port}  {icon} {service}  fingerprinting...", end=" ", flush=True)

        fp = fingerprint_port(ip, port)
        version = (fp.get("version","") or fp.get("redis_version","") or
                   fp.get("banner_raw","")[:50] or "")

        # CVE / vulnerability hints
        cve_hints = get_cve_hints(service, fp)

        entry = {
            # Identificação
            "ip":         ip,
            "label":      label,
            "ptr":        ptr,
            "os_hint":    os_hint,
            "timestamp":  datetime.now().strftime("%H:%M:%S"),
            # Porta
            "porta":      port,
            "servico":    service,
            "descricao":  desc,
            "icon":       icon,
            "risco":      risk,
            "version":    str(version)[:120],
            # Banner e dados brutos
            "banner_raw": fp.get("banner_raw","")[:500],
            # HTTP
            "http_status":           fp.get("http_status",""),
            "http_status_msg":       fp.get("http_status_msg",""),
            "http_title":            fp.get("http_title",""),
            "server":                fp.get("server",""),
            "x_powered_by":          fp.get("x_powered_by",""),
            "content_type":          fp.get("content_type",""),
            "hsts":                  fp.get("hsts",""),
            "x_frame":               fp.get("x_frame",""),
            "via":                   fp.get("via",""),
            "cf_ray":                fp.get("cf_ray",""),
            "cors":                  fp.get("cors",""),
            "technologies":          fp.get("technologies",[]),
            "page_size":             fp.get("page_size",""),
            "links_found":           fp.get("links_found",""),
            "forms_found":           fp.get("forms_found",""),
            "emails_found":          fp.get("emails_found",[]),
            "missing_sec_headers":   fp.get("missing_security_headers",[]),
            "robots_disallow":       fp.get("robots_hint",[]),
            "all_headers":           fp.get("headers",{}),
            # TLS
            "tls_version":           fp.get("tls_version",""),
            "cipher_name":           fp.get("cipher_name",""),
            "cipher_bits":           fp.get("cipher_bits",""),
            "cipher_weak":           fp.get("cipher_weak",""),
            "tls_deprecated":        fp.get("tls_deprecated",""),
            "cert_cn":               fp.get("cert_cn",""),
            "cert_org":              fp.get("cert_org",""),
            "cert_country":          fp.get("cert_country",""),
            "cert_locality":         fp.get("cert_locality",""),
            "cert_state":            fp.get("cert_state",""),
            "issuer_cn":             fp.get("issuer_cn",""),
            "issuer_org":            fp.get("issuer_org",""),
            "cert_not_before":       fp.get("cert_not_before",""),
            "cert_not_after":        fp.get("cert_not_after",""),
            "cert_days_left":        fp.get("cert_days_left",""),
            "cert_expired":          fp.get("cert_expired",""),
            "cert_self_signed":      fp.get("cert_self_signed",""),
            "cert_sans":             fp.get("cert_sans",[]),
            "cert_sans_count":       fp.get("cert_sans_count",""),
            # Protocolos específicos
            "smtp_capabilities":     fp.get("capabilities",[]),
            "smtp_starttls":         fp.get("starttls",""),
            "smtp_vrfy_enabled":     fp.get("vrfy_enabled",""),
            "smtp_mta_hostname":     fp.get("mta_hostname",""),
            "dns_version":           fp.get("dns_version",""),
            "dns_recursive":         fp.get("recursive",""),
            "dns_open_resolver":     fp.get("open_resolver",""),
            "dns_hostname":          fp.get("dns_hostname",""),
            "ssh_software":          fp.get("software",""),
            "ssh_vendor":            fp.get("vendor",""),
            "ssh_openssh_version":   fp.get("openssh_version",""),
            "ssh_weak_kex":          fp.get("weak_kex",[]),
            "ftp_anonymous":         fp.get("anonymous_login",""),
            "ftp_features":          fp.get("features",""),
            "ftp_workdir":           fp.get("working_dir",""),
            "ldap_anon_bind":        fp.get("anonymous_bind",""),
            "ldap_contexts":         fp.get("naming_contexts",[]),
            "mysql_ssl":             fp.get("ssl_supported",""),
            "mysql_thread_id":       fp.get("thread_id",""),
            "postgres_auth":         fp.get("auth_method",""),
            "postgres_no_auth":      fp.get("unauthenticated_access",""),
            "redis_info": {k:v for k,v in fp.items() if k in
                          ("redis_version","os","arch_bits","uptime_in_days",
                           "used_memory_human","connected_clients","role",
                           "db_keys","config_bind")},
            "redis_no_auth":         fp.get("auth_required") == False,
            "es_cluster":            fp.get("cluster_name",""),
            "es_node":               fp.get("node_name",""),
            "es_indices":            fp.get("exposed_indices",[]),
            "es_indices_count":      fp.get("indices_count",""),
            "mongo_databases":       fp.get("databases",[]),
            "mongo_no_auth":         fp.get("unauthenticated_access",""),
            "smb_version":           fp.get("version","") if port==445 else "",
            "smb_dialect":           fp.get("dialect",""),
            "smb_v1":                fp.get("smb1",""),
            "smb_v1_vulnerable":     fp.get("smb1_vulnerable",""),
            "vnc_security":          fp.get("security_types",[]),
            "vnc_no_auth":           fp.get("no_auth",""),
            "rdp_responds":          fp.get("responds",""),
            "rdp_cert_cn":           fp.get("rdp_cert_cn",""),
            "rdp_nla":               fp.get("nla_required",""),
            "memcached_items":       fp.get("curr_items",""),
            "memcached_no_auth":     fp.get("unauthenticated_access",""),
            "docker_version":        fp.get("version","") if port in (2375,2376) else "",
            "docker_containers":     fp.get("containers",[]),
            "docker_no_auth":        fp.get("unauthenticated_access",""),
            "zookeeper_mode":        fp.get("mode",""),
            "snmp_community":        fp.get("community_hit",""),
            "snmp_sysdescr":         fp.get("sys_descr_raw",""),
            "telnet_device":         fp.get("device_hint",""),
            # OSINT / WHOIS
            "whois_org":             whois.get("whois_org",""),
            "whois_company":         whois.get("whois_company",""),
            "whois_abuse":           whois.get("whois_abuse",""),
            "whois_hostname":        whois.get("whois_hostname",""),
            # CVE hints
            "cve_hints":             cve_hints,
            "cve_count":             len(cve_hints),
            # Geo
            **geo,
            # Erro se houve
            "fp_error": fp.get("error",""),
            # Raw para risk scoring (não exportado no mapa)
            "_fp_raw": fp,
        }
        results.append(entry)

        with state_lock:
            scan_state["devices"].append(entry)
            scan_state["found"] += 1
            scan_state["log"].append(
                f"[{entry['timestamp']}] {icon} {ip}:{port} ({service})"
                + (f" v{str(version)[:30]}" if version else "")
                + (f" ⚠{len(cve_hints)}CVE" if cve_hints else "")
                + f"  {geo['cidade']}, {geo['pais']}"
            )
            if len(scan_state["log"]) > 500:
                scan_state["log"] = scan_state["log"][-500:]

        print(f"  → {str(version)[:40] or 'OK'}" + (f" [{len(cve_hints)} CVEs]" if cve_hints else ""))
        flush_json()

    # Host summary
    if results:
        host_risk_score = compute_host_risk(results)
        svc_list = ", ".join(f":{r['porta']}({r['servico']})" for r in results[:6])
        host_entry = {
            "ip":          ip,
            "label":       label,
            "ptr":         ptr,
            "os_hint":     os_hint,
            "open_ports":  [r["porta"] for r in results],
            "services":    [r["servico"] for r in results],
            "risk_score":  host_risk_score,
            "risk_level":  "CRÍTICO" if host_risk_score >= 70 else
                           "ALTO" if host_risk_score >= 40 else
                           "MÉDIO" if host_risk_score >= 15 else "BAIXO",
            "cve_total":   sum(r["cve_count"] for r in results),
            "latitude":    results[0].get("latitude"),
            "longitude":   results[0].get("longitude"),
            "pais":        results[0].get("pais",""),
            "cidade":      results[0].get("cidade",""),
            "isp":         results[0].get("isp",""),
            "whois_org":   whois.get("whois_org",""),
            "timestamp":   datetime.now().strftime("%H:%M:%S"),
        }
        with state_lock:
            scan_state["hosts"].append(host_entry)
            scan_state["notifs"].append({
                "msg":    (f"🚨 CRÍTICO" if host_risk_score >= 70 else
                           f"⚠️  ALTO"   if host_risk_score >= 40 else
                           f"✅")
                          + f" {ip} — {len(results)} porta(s): {svc_list}  [score={host_risk_score}]",
                "ts":     datetime.now().strftime("%H:%M:%S"),
                "found":  scan_state["found"],
            })
            if len(scan_state["notifs"]) > 80:
                scan_state["notifs"] = scan_state["notifs"][-80:]

    with state_lock:
        found_now = scan_state["found"]
    check_notifs(found_now)
    flush_json()

    # Remove _fp_raw antes de retornar (não precisa ficar no JSON)
    for r in results:
        r.pop("_fp_raw", None)
    return results

# ── CSV ───────────────────────────────────────────────────────────────
def save_csv(records):
    fields = ["ip","label","porta","servico","risco","version","banner_raw",
              "http_status","http_title","server","x_powered_by","technologies",
              "tls_version","cipher_name","cipher_bits","cipher_weak","tls_deprecated",
              "cert_cn","cert_org","issuer_org","cert_not_after","cert_days_left",
              "cert_expired","cert_self_signed","cert_sans_count",
              "dns_version","dns_recursive","dns_open_resolver",
              "ssh_software","ssh_vendor","ssh_weak_kex",
              "ftp_anonymous","mysql_ssl","postgres_auth","postgres_no_auth",
              "smb_version","smb_dialect","smb_v1","smb_v1_vulnerable",
              "mongo_databases","mongo_no_auth","es_indices_count",
              "redis_no_auth","memcached_no_auth","docker_no_auth",
              "vnc_no_auth","snmp_community","ldap_anon_bind",
              "cve_count","cve_hints",
              "ptr","os_hint","whois_org","whois_company","whois_abuse",
              "latitude","longitude","pais","pais_iso","regiao","cidade",
              "cep","isp","asn","timezone","timestamp"]
    with open(CSV_OUTPUT,"w",newline="",encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in records:
            row = dict(r)
            row["technologies"]  = ", ".join(r.get("technologies",[]))
            row["ssh_weak_kex"]  = ", ".join(r.get("ssh_weak_kex",[]))
            row["mongo_databases"]= ", ".join(r.get("mongo_databases",[]))
            row["es_indices"]    = ", ".join(r.get("es_indices",[]))
            row["cve_hints"]     = "; ".join(f"{c['id']}:{c['severity']}" for c in r.get("cve_hints",[]))
            w.writerow(row)
    print(f"\n✓ CSV salvo: {CSV_OUTPUT}  ({len(records)} registros)")

# ── Servidor HTTP ─────────────────────────────────────────────────────
class SilentHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
    def end_headers(self):
        self.send_header("Cache-Control","no-cache,no-store")
        self.send_header("Access-Control-Allow-Origin","*")
        super().end_headers()

def start_server():
    os.chdir(SCRIPT_DIR)
    try:
        srv = http.server.HTTPServer(("127.0.0.1", HTTP_PORT), SilentHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return True
    except OSError:
        return False

# ── Pipeline ──────────────────────────────────────────────────────────
def run_scan(ip_list):
    if not ip_list: print("Nenhum IP."); return

    with open(MAP_OUTPUT,"w",encoding="utf-8") as f:
        f.write(MAP_HTML)
    print(f"✓ mapa.html gerado")

    notif_done.clear()
    with state_lock:
        scan_state.update({
            "running":True,"total":len(ip_list),"done":0,"found":0,
            "start_time":time.time(),"current_ip":"","log":[],
            "devices":[],"notifs":[],"hosts":[],
        })
    flush_json()

    server_ok = start_server()
    if server_ok:
        url = f"http://127.0.0.1:{HTTP_PORT}/mapa.html"
        print(f"\n🌐 Mapa ao vivo → {url}")
        time.sleep(0.5)
        webbrowser.open(url)
    else:
        print(f"\n⚠ Porta {HTTP_PORT} ocupada. Abra: {MAP_OUTPUT}")

    print(f"\n[*] {len(ip_list)} alvos  |  {len(TARGET_PORTS)} portas/alvo  |  {MAX_WORKERS} workers\n")
    t0 = time.time()
    geo_reader = geoip2.database.Reader(GEOIP_DB_PATH) if GEOIP_DB_PATH else None

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futs = {ex.submit(scan_ip, ip, geo_reader, lbl): (ip,lbl) for ip,lbl in ip_list}
        for fut in as_completed(futs):
            fut.result()
            with state_lock: scan_state["done"] += 1
            flush_json()

    if geo_reader: geo_reader.close()
    with state_lock:
        scan_state["running"] = False
        final  = list(scan_state["devices"])
        hosts  = list(scan_state["hosts"])
    flush_json()

    elapsed = time.time()-t0
    print(f"\n{'='*70}")
    print(f"  ✓ Concluído em {elapsed:.1f}s  |  {len(ip_list)} alvos  |  {len(final)} portas abertas")
    print(f"  ✓ Hosts únicos com portas: {len(hosts)}")
    # Top risk hosts
    top = sorted(hosts, key=lambda x: x.get("risk_score",0), reverse=True)[:5]
    if top:
        print(f"\n  🎯 TOP RISK HOSTS:")
        for h in top:
            print(f"    [{h['risk_level']:8}] {h['ip']:20} score={h['risk_score']:3}  "
                  f"{h['cve_total']} CVEs  {h.get('label','')}")
    save_csv(final)
    print(f"\n  ✓ devices.csv → {CSV_OUTPUT}")
    print(f"  ✓ mapa.html   → {MAP_OUTPUT}")
    if server_ok: print(f"  ✓ Live        → http://127.0.0.1:{HTTP_PORT}/mapa.html")
    print(f"{'='*70}")

# ── Menu ──────────────────────────────────────────────────────────────
def menu():
    while True:
        print("\n📋 Opções:")
        print("  1. Digitar IPs manualmente")
        print("  2. Carregar de arquivo  (ip,label  ou um por linha)")
        print("  3. Base global — 50+ alvos (empresas + governos + ISPs)")
        print("  4. Escanear CIDR  (ex: 192.168.1.0/24)")
        print("  5. Sair")
        op = input("Escolha: ").strip()
        if op == "1":
            ips = []
            print("IPs separados por vírgula (linha vazia finaliza):")
            while True:
                l = input("IP(s): ").strip()
                if not l: break
                for p in l.replace(";",",").split(","):
                    ip = p.strip()
                    if ip:
                        try: socket.inet_aton(ip); ips.append((ip,""))
                        except: print(f"  ⚠ Inválido: {ip}")
            if ips: run_scan(list(dict.fromkeys(ips)))
        elif op == "2":
            path = input("Caminho do arquivo: ").strip().strip('"')
            if not os.path.isfile(path): print(f"✗ Não encontrado: {path}"); continue
            ips = []
            with open(path,encoding="utf-8",errors="ignore") as f:
                for l in f:
                    l = l.strip()
                    if not l or l.startswith("#"): continue
                    parts = l.split(",",1); ip = parts[0].strip()
                    lbl = parts[1].strip() if len(parts)>1 else ""
                    try: socket.inet_aton(ip); ips.append((ip,lbl))
                    except: pass
            print(f"✓ {len(ips)} IPs.")
            if ips: run_scan(ips)
        elif op == "3":
            print(f"\n✓ {len(IPS_EXEMPLO)} alvos globais")
            run_scan(list(IPS_EXEMPLO))
        elif op == "4":
            cidr = input("CIDR: ").strip()
            try:
                hosts = [(str(h),"") for h in ipaddress.ip_network(cidr,strict=False).hosts()]
                print(f"✓ {len(hosts)} hosts"); run_scan(hosts)
            except ValueError as ex: print(f"✗ CIDR inválido: {ex}")
        elif op == "5":
            print("Saindo..."); break
        else:
            print("Opção inválida.")

# ═══════════════════════════════════════════════════════════════════════
#  HTML — NETSCOPE MAP v5 — SIGINT Intelligence Platform
# ═══════════════════════════════════════════════════════════════════════
MAP_HTML = r"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NETSCOPE v5 — SIGINT Intelligence Platform</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"/>
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Orbitron:wght@400;700;900&family=Exo+2:wght@300;400;600&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#020408;--panel:#050a10;--bdr:rgba(0,220,255,.12);--bdr2:rgba(0,220,255,.22);
  --acc:#00dcff;--acc2:#0066dd;--grn:#00ffb3;--amb:#ffbb00;--red:#ff2255;--crit:#ff0033;
  --txt:#9abccc;--txt2:#3a5870;--txt3:#1e2e3a;
  --mono:'Share Tech Mono',monospace;--disp:'Orbitron',sans-serif;--body:'Exo 2',sans-serif;
  --risk-critico:#ff0033;--risk-alto:#ff7700;--risk-medio:#ffbb00;--risk-baixo:#00ffb3;
}
*{box-sizing:border-box;margin:0;padding:0}
html,body{width:100%;height:100%;overflow:hidden;background:var(--bg);color:var(--txt);font-family:var(--body)}
#app{display:flex;width:100vw;height:100vh}
#mw{flex:1;position:relative;overflow:hidden}
#map{width:100%;height:100%}
#mw::before{content:'';position:absolute;inset:0;pointer-events:none;z-index:3;
  background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,220,255,.005) 2px,rgba(0,220,255,.005) 4px)}
#mw::after{content:'';position:absolute;inset:0;pointer-events:none;z-index:2;
  background:radial-gradient(ellipse at center,transparent 45%,rgba(2,4,8,.7) 100%)}
/* panel */
#panel{width:400px;flex-shrink:0;height:100vh;background:var(--panel);
  border-left:1px solid var(--bdr2);display:flex;flex-direction:column;z-index:100;
  box-shadow:-8px 0 60px rgba(0,0,0,.95)}
/* resize handle */
#rh{width:5px;flex-shrink:0;cursor:col-resize;background:var(--bdr);transition:background .2s}
#rh:hover{background:var(--acc)}
/* header */
#ph{padding:13px 16px 11px;background:linear-gradient(180deg,#030710,var(--panel));
  border-bottom:1px solid var(--bdr2);position:relative;overflow:hidden;flex-shrink:0}
#ph::before{content:'';position:absolute;top:0;left:0;right:0;height:1px;
  background:linear-gradient(90deg,transparent,var(--acc),transparent)}
.ph-row{display:flex;align-items:center;gap:9px}
.sdot{width:8px;height:8px;border-radius:50%;background:var(--crit);
  box-shadow:0 0 10px var(--crit);animation:bl 1s infinite;flex-shrink:0}
.sdot.idle{background:var(--txt2);box-shadow:none;animation:none}
@keyframes bl{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.15;transform:scale(2)}}
#ph-t{font-family:var(--disp);font-size:14px;font-weight:900;letter-spacing:3px;
  color:var(--acc);text-shadow:0 0 18px rgba(0,220,255,.5)}
#ph-sub{font-size:8px;color:var(--txt2);letter-spacing:2px;margin-top:2px;font-family:var(--mono)}
#ph-cip{font-family:var(--mono);font-size:9px;color:var(--amb);margin-top:5px;letter-spacing:1px}
/* progress */
#prog-wrap{padding:8px 16px 0;flex-shrink:0;border-bottom:1px solid var(--bdr)}
#prog-bar{height:2px;background:var(--txt3);border-radius:1px;overflow:hidden;margin-bottom:4px}
#prog-fill{height:100%;background:linear-gradient(90deg,var(--acc2),var(--acc));
  transition:width .4s;box-shadow:0 0 8px var(--acc)}
.prog-row{display:flex;justify-content:space-between;font-family:var(--mono);
  font-size:8px;color:var(--txt2);letter-spacing:1px;padding-bottom:6px}
/* stats */
#stats{display:grid;grid-template-columns:repeat(4,1fr);border-bottom:1px solid var(--bdr);flex-shrink:0}
.st{padding:9px 4px;text-align:center;border-right:1px solid var(--bdr)}
.st:last-child{border-right:none}
.sv{font-family:var(--disp);font-size:16px;font-weight:700;color:var(--acc);transition:color .3s,text-shadow .3s}
.sl{font-size:7px;color:var(--txt2);letter-spacing:1.5px;text-transform:uppercase;margin-top:3px;font-family:var(--mono)}
#sf .sv{color:var(--grn);text-shadow:0 0 12px rgba(0,255,179,.4)}
#sr .sv{color:var(--amb);text-shadow:0 0 12px rgba(255,187,0,.4)}
#sc .sv{color:var(--crit);text-shadow:0 0 12px rgba(255,0,51,.5)}
/* tabs */
#tabs{display:flex;border-bottom:1px solid var(--bdr);flex-shrink:0}
.tab{flex:1;padding:9px 4px;text-align:center;font-family:var(--mono);font-size:8px;
  letter-spacing:1.5px;text-transform:uppercase;color:var(--txt2);cursor:pointer;
  border-right:1px solid var(--bdr);transition:all .2s;user-select:none}
.tab:last-child{border-right:none}
.tab.on{color:var(--acc);background:rgba(0,220,255,.07);border-bottom:2px solid var(--acc)}
.tab:hover:not(.on){color:var(--txt);background:rgba(255,255,255,.03)}
/* content area */
#content{flex:1;overflow:hidden;position:relative}
.pane{position:absolute;inset:0;overflow-y:auto;display:none}
.pane.on{display:block}
.pane::-webkit-scrollbar{width:4px}
.pane::-webkit-scrollbar-track{background:transparent}
.pane::-webkit-scrollbar-thumb{background:var(--bdr2);border-radius:2px}
/* device cards */
.dc{padding:11px 14px;border-bottom:1px solid var(--bdr);cursor:pointer;
  transition:background .15s;position:relative}
.dc:hover{background:rgba(0,220,255,.05)}
.dc-top{display:flex;justify-content:space-between;align-items:center;margin-bottom:4px}
.dc-ip{font-family:var(--mono);font-size:12px;color:var(--acc);font-weight:700}
.dc-t{font-family:var(--mono);font-size:9px;color:var(--txt2)}
.dc-lbl{font-size:9px;color:var(--txt2);margin-bottom:4px;font-family:var(--mono);letter-spacing:.5px}
.dc-bdg{display:flex;flex-wrap:wrap;gap:4px;margin-bottom:4px}
.bdg{font-family:var(--mono);font-size:9px;padding:2px 6px;border-radius:3px;font-weight:700}
.b-p{background:rgba(0,220,255,.12);color:var(--acc)}
.b-s{background:rgba(0,255,179,.08);color:var(--grn)}
.b-critico{background:rgba(255,0,51,.18);color:var(--crit);animation:blink-r .8s infinite}
@keyframes blink-r{50%{opacity:.5}}
.b-alto{background:rgba(255,119,0,.15);color:#ff9933}
.b-medio{background:rgba(255,187,0,.12);color:var(--amb)}
.b-baixo{background:rgba(0,255,179,.08);color:var(--grn)}
.dc-loc{font-size:9px;color:var(--txt2);margin-bottom:3px}
.dc-cve{font-size:9px;color:var(--red);font-family:var(--mono)}
.dc-inf{font-size:9px;color:var(--txt);font-family:var(--mono);word-break:break-all}
/* risk score bar */
.risk-bar-wrap{display:flex;align-items:center;gap:6px;margin-top:4px}
.risk-bar{flex:1;height:3px;background:var(--txt3);border-radius:2px;overflow:hidden}
.risk-fill{height:100%;border-radius:2px;transition:width .5s}
.risk-label{font-family:var(--mono);font-size:8px;min-width:24px;text-align:right}
/* filters pane */
#pane-filters{padding:12px}
.frow{margin-bottom:12px}
.fl{font-family:var(--mono);font-size:9px;color:var(--txt2);letter-spacing:1.5px;
  text-transform:uppercase;margin-bottom:6px}
#fq{width:100%;background:var(--txt3);border:1px solid var(--bdr2);color:var(--txt);
  padding:7px 10px;font-family:var(--mono);font-size:11px;outline:none;border-radius:3px}
#fq:focus{border-color:var(--acc)}
.chips{display:flex;flex-wrap:wrap;gap:4px}
.chip{font-family:var(--mono);font-size:9px;padding:3px 8px;border:1px solid var(--bdr2);
  border-radius:12px;cursor:pointer;transition:all .15s;color:var(--txt2)}
.chip:hover{color:var(--txt);border-color:var(--txt2)}
.chip.on{color:var(--acc);border-color:var(--acc);background:rgba(0,220,255,.12)}
.chip.on-critico{color:var(--crit);border-color:var(--crit);background:rgba(255,0,51,.12)}
.chip.on-alto{color:#ff9933;border-color:#ff9933;background:rgba(255,119,0,.12)}
.chip.on-medio{color:var(--amb);border-color:var(--amb);background:rgba(255,187,0,.1)}
.chip.on-baixo{color:var(--grn);border-color:var(--grn);background:rgba(0,255,179,.08)}
.btn{font-family:var(--mono);font-size:9px;padding:5px 12px;background:transparent;
  border:1px solid var(--bdr2);color:var(--txt2);cursor:pointer;border-radius:3px;
  letter-spacing:1px;transition:all .2s}
.btn:hover{border-color:var(--acc);color:var(--acc)}
.btn-exp{background:rgba(0,220,255,.08);border-color:var(--acc);color:var(--acc)}
/* export bar */
#exp-bar{padding:8px 12px;border-top:1px solid var(--bdr);display:flex;gap:6px;
  flex-shrink:0;flex-wrap:wrap}
/* log */
.ll{font-family:var(--mono);font-size:9px;color:var(--txt2);padding:3px 12px;
  border-bottom:1px solid rgba(0,220,255,.04);line-height:1.5}
.ll.f{color:var(--txt);animation:hl .8s}
@keyframes hl{from{background:rgba(0,220,255,.1)}}
/* notifs */
.notif{padding:10px 14px;border-bottom:1px solid var(--bdr);font-family:var(--mono)}
.notif.crit{background:rgba(255,0,51,.06)}
.nm{font-size:10px;color:var(--txt);margin-bottom:3px}
.nk{font-size:8px;color:var(--txt2)}
#ne{padding:20px;text-align:center;font-family:var(--mono);font-size:10px;color:var(--txt2)}
/* hosts pane */
.hc{padding:11px 14px;border-bottom:1px solid var(--bdr);cursor:pointer;transition:background .15s}
.hc:hover{background:rgba(0,220,255,.04)}
.hc-top{display:flex;justify-content:space-between;align-items:center;margin-bottom:5px}
.hc-ip{font-family:var(--mono);font-size:12px;color:var(--acc);font-weight:700}
.hc-score{font-family:var(--mono);font-size:10px;font-weight:700}
.hc-meta{font-size:9px;color:var(--txt2);margin-bottom:4px;font-family:var(--mono)}
.hc-ports{display:flex;flex-wrap:wrap;gap:3px;margin-bottom:4px}
.hc-p{font-family:var(--mono);font-size:8px;padding:1px 5px;border-radius:2px;
  background:rgba(0,220,255,.1);color:var(--acc)}
/* detail overlay */
#detail-overlay{position:fixed;inset:0;background:rgba(2,4,8,.85);z-index:1000;
  display:flex;align-items:center;justify-content:center;opacity:0;pointer-events:none;
  transition:opacity .3s;backdrop-filter:blur(4px)}
#detail-overlay.open{opacity:1;pointer-events:all}
#detail-box{width:min(860px,96vw);max-height:90vh;background:var(--panel);
  border:1px solid var(--bdr2);display:flex;flex-direction:column;overflow:hidden;
  box-shadow:0 0 80px rgba(0,0,0,.9),0 0 30px rgba(0,220,255,.1)}
#dh{padding:14px 18px;border-bottom:1px solid var(--bdr2);display:flex;
  justify-content:space-between;align-items:flex-start;flex-shrink:0;
  background:linear-gradient(180deg,#040a14,var(--panel))}
#dh-ip{font-family:var(--disp);font-size:18px;font-weight:900;color:var(--acc);
  text-shadow:0 0 20px rgba(0,220,255,.4)}
#dh-label{font-family:var(--mono);font-size:10px;color:var(--txt2);margin-top:4px}
#dh-close{background:none;border:1px solid var(--bdr2);color:var(--txt2);
  width:28px;height:28px;cursor:pointer;font-size:14px;transition:all .2s;border-radius:3px;
  display:flex;align-items:center;justify-content:center}
#dh-close:hover{border-color:var(--crit);color:var(--crit)}
/* detail tabs */
#dtabs{display:flex;border-bottom:1px solid var(--bdr);flex-shrink:0;overflow-x:auto}
.dtab{padding:8px 14px;font-family:var(--mono);font-size:9px;letter-spacing:1.5px;
  text-transform:uppercase;color:var(--txt2);cursor:pointer;border-bottom:2px solid transparent;
  white-space:nowrap;transition:all .2s}
.dtab:hover{color:var(--txt)}
.dtab.on{color:var(--acc);border-bottom-color:var(--acc)}
/* detail body */
#detail-body{flex:1;overflow-y:auto;padding:0}
#detail-body::-webkit-scrollbar{width:4px}
#detail-body::-webkit-scrollbar-thumb{background:var(--bdr2)}
.dpane{display:none;padding:16px 18px}
.dpane.on{display:block}
/* host summary section */
.d-section{margin-bottom:20px}
.d-sec-title{font-family:var(--disp);font-size:9px;letter-spacing:3px;color:var(--acc);
  text-transform:uppercase;margin-bottom:10px;padding-bottom:4px;
  border-bottom:1px solid var(--bdr)}
.d-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:8px}
.d-field{background:var(--txt3);padding:8px 10px;border-radius:3px;
  border-left:2px solid var(--bdr2)}
.d-field.warn{border-left-color:var(--amb)}
.d-field.danger{border-left-color:var(--crit);background:rgba(255,0,51,.05)}
.d-field.ok{border-left-color:var(--grn)}
.d-key{font-family:var(--mono);font-size:8px;color:var(--txt2);letter-spacing:1px;
  text-transform:uppercase;margin-bottom:3px}
.d-val{font-family:var(--mono);font-size:10px;color:var(--txt);word-break:break-all}
/* CVE table */
.cve-table{width:100%;border-collapse:collapse}
.cve-table th{font-family:var(--mono);font-size:8px;letter-spacing:1.5px;color:var(--txt2);
  text-transform:uppercase;padding:6px 10px;border-bottom:1px solid var(--bdr);text-align:left}
.cve-table td{font-family:var(--mono);font-size:9px;padding:7px 10px;
  border-bottom:1px solid rgba(0,220,255,.05)}
.cve-table tr:hover td{background:rgba(0,220,255,.03)}
.cve-id{color:var(--acc);font-weight:700}
.cve-CRITICO{color:var(--crit)}
.cve-ALTO{color:#ff9933}
.cve-MEDIO{color:var(--amb)}
.cve-BAIXO{color:var(--grn)}
/* port tabs within detail */
#port-tabs{display:flex;flex-wrap:wrap;gap:4px;padding:12px 18px;
  border-bottom:1px solid var(--bdr);background:rgba(0,0,0,.3)}
.ptab{font-family:var(--mono);font-size:9px;padding:4px 10px;border-radius:3px;
  background:var(--txt3);border:1px solid var(--bdr);cursor:pointer;
  color:var(--txt2);transition:all .15s}
.ptab.on{background:rgba(0,220,255,.15);border-color:var(--acc);color:var(--acc)}
.ptab.risk-critico{border-color:rgba(255,0,51,.4);color:#ff6680}
.ptab.risk-alto{border-color:rgba(255,119,0,.4);color:#ffaa66}
.ptab.risk-medio{border-color:rgba(255,187,0,.3);color:#ffd966}
.ptab.on.risk-critico{background:rgba(255,0,51,.15);border-color:var(--crit);color:var(--crit)}
.port-section{display:none;padding:16px 18px}
.port-section.on{display:block}
/* risk score display */
.risk-score-big{display:flex;align-items:center;gap:16px;padding:12px 18px;
  border-bottom:1px solid var(--bdr);background:rgba(0,0,0,.3)}
.rsb-num{font-family:var(--disp);font-size:36px;font-weight:900}
.rsb-label{font-family:var(--disp);font-size:10px;letter-spacing:2px}
.rsb-bar{flex:1;height:6px;background:var(--txt3);border-radius:3px;overflow:hidden}
.rsb-fill{height:100%;border-radius:3px}
/* hud */
#hud{position:absolute;bottom:20px;left:20px;z-index:10;font-family:var(--mono);
  font-size:9px;color:var(--txt2);background:rgba(2,4,8,.8);padding:8px 12px;
  border:1px solid var(--bdr);border-radius:3px;pointer-events:none;letter-spacing:.8px}
/* radar */
#radar-wrap{padding:10px 14px;border-bottom:1px solid var(--bdr);flex-shrink:0}
#radar{width:80px;height:80px;border-radius:50%;border:1px solid var(--bdr2);
  background:radial-gradient(circle,rgba(0,220,255,.04),transparent),var(--bg);
  position:relative;overflow:hidden;margin:0 auto}
#radar::before{content:'';position:absolute;inset:0;border-radius:50%;
  background:conic-gradient(from 0deg,transparent 60%,rgba(0,220,255,.15) 100%);
  animation:sweep 3s linear infinite}
@keyframes sweep{to{transform:rotate(360deg)}}
#radar::after{content:'';position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);
  width:2px;height:2px;border-radius:50%;background:var(--acc)}
.rdot{position:absolute;width:4px;height:4px;border-radius:50%;background:var(--crit);
  transform:translate(-50%,-50%);box-shadow:0 0 4px var(--crit)}
.nd{padding:20px;text-align:center;font-family:var(--mono);font-size:10px;color:var(--txt2)}
/* map markers */
.leaflet-popup-content-wrapper{background:var(--panel);color:var(--txt);
  border:1px solid var(--bdr2);border-radius:3px;box-shadow:0 4px 30px rgba(0,0,0,.8)}
.leaflet-popup-tip{background:var(--panel)}
.leaflet-popup-content{font-family:var(--mono);font-size:10px}
</style>
</head>
<body>
<div id="app">
<!-- MAP -->
<div id="mw">
  <div id="map"></div>
  <div id="hud">
    <div id="hl">Aguardando scan...</div>
  </div>
</div>

<!-- RESIZE HANDLE -->
<div id="rh"></div>

<!-- PANEL -->
<div id="panel">
  <!-- Header -->
  <div id="ph">
    <div class="ph-row">
      <div class="sdot" id="sdot"></div>
      <div>
        <div id="ph-t">NETSCOPE v5</div>
        <div id="ph-sub">SIGINT · NETWORK INTELLIGENCE PLATFORM</div>
      </div>
    </div>
    <div id="ph-cip" id="cip">⟶ —</div>
  </div>

  <!-- Progress -->
  <div id="prog-wrap">
    <div id="prog-bar"><div id="prog-fill" style="width:0%"></div></div>
    <div class="prog-row">
      <span id="pl" style="letter-spacing:1px">INITIALIZING...</span>
      <span id="pp">0%</span>
    </div>
  </div>

  <!-- Stats -->
  <div id="stats">
    <div class="st">
      <div class="sv" id="sv-t">0</div>
      <div class="sl">TARGETS</div>
    </div>
    <div class="st" id="sf">
      <div class="sv" id="sv-f">0</div>
      <div class="sl">OPEN PORTS</div>
    </div>
    <div class="st" id="sr">
      <div class="sv" id="sv-r">0</div>
      <div class="sl">HIGH RISK</div>
    </div>
    <div class="st" id="sc">
      <div class="sv" id="sv-c">0</div>
      <div class="sl">CRITICAL</div>
    </div>
  </div>

  <!-- Tabs -->
  <div id="tabs">
    <div class="tab on" data-t="devices">PORTS</div>
    <div class="tab" data-t="hosts">HOSTS</div>
    <div class="tab" data-t="filters">FILTERS</div>
    <div class="tab" data-t="notifs">ALERTS</div>
    <div class="tab" data-t="log">LOG</div>
  </div>

  <!-- Content panes -->
  <div id="content">
    <div class="pane on" id="pane-devices"></div>
    <div class="pane" id="pane-hosts"></div>
    <div class="pane" id="pane-filters">
      <div style="padding:12px">
        <div class="frow">
          <div class="fl">Search</div>
          <input id="fq" placeholder="IP · service · country · CVE · banner..." oninput="applyF()">
        </div>
        <div class="frow">
          <div class="fl">Risk Level</div>
          <div class="chips" id="cp-risk">
            <div class="chip" data-risk="critico" onclick="tC(this,'risk')">CRITICO</div>
            <div class="chip" data-risk="alto"    onclick="tC(this,'risk')">ALTO</div>
            <div class="chip" data-risk="medio"   onclick="tC(this,'risk')">MEDIO</div>
            <div class="chip" data-risk="baixo"   onclick="tC(this,'risk')">BAIXO</div>
          </div>
        </div>
        <div class="frow">
          <div class="fl">Ports</div>
          <div class="chips" id="cp-port"></div>
        </div>
        <div class="frow">
          <div class="fl">Services</div>
          <div class="chips" id="cp-svc"></div>
        </div>
        <div class="frow">
          <div class="fl">Countries</div>
          <div class="chips" id="cp-cty"></div>
        </div>
        <div class="frow">
          <div class="fl">CVE / Findings</div>
          <div class="chips">
            <div class="chip" id="chip-cve" onclick="toggleCVE(this)">Has CVE findings</div>
            <div class="chip" id="chip-noauth" onclick="toggleNoAuth(this)">Unauth. Access</div>
          </div>
        </div>
        <button class="btn" onclick="clearF()" style="margin-top:4px">✕ Clear filters</button>
      </div>
    </div>
    <div class="pane" id="pane-notifs">
      <div id="ne">Aguardando alertas...</div>
    </div>
    <div class="pane" id="pane-log"></div>
  </div>

  <!-- Export bar -->
  <div id="exp-bar">
    <button class="btn btn-exp" onclick="exCSV()">↓ CSV</button>
    <button class="btn btn-exp" onclick="exJSON()">↓ JSON</button>
    <button class="btn btn-exp" onclick="exReport()">↓ REPORT</button>
    <button class="btn" onclick="exHTML()">↓ MAP</button>
  </div>
</div>
</div>

<!-- DETAIL OVERLAY -->
<div id="detail-overlay">
  <div id="detail-box">
    <div id="dh">
      <div>
        <div id="dh-ip">—</div>
        <div id="dh-label"></div>
      </div>
      <button id="dh-close" onclick="closeDetail()">✕</button>
    </div>
    <div id="dtabs">
      <div class="dtab on" data-dp="overview" onclick="switchDTab(this,'overview')">OVERVIEW</div>
      <div class="dtab" data-dp="cve"      onclick="switchDTab(this,'cve')">CVE / FINDINGS</div>
      <div class="dtab" data-dp="ports"    onclick="switchDTab(this,'ports')">PORTS DETAIL</div>
      <div class="dtab" data-dp="intel"    onclick="switchDTab(this,'intel')">INTEL / OSINT</div>
      <div class="dtab" data-dp="tls"      onclick="switchDTab(this,'tls')">TLS / CERTS</div>
    </div>
    <div id="detail-body">
      <div class="dpane on" id="dp-overview"></div>
      <div class="dpane"    id="dp-cve"></div>
      <div class="dpane"    id="dp-ports"></div>
      <div class="dpane"    id="dp-intel"></div>
      <div class="dpane"    id="dp-tls"></div>
    </div>
  </div>
</div>

<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script>
// ── State ──
let all=[], allHosts=[], mkrs={}, mapMoved=false, logN=0, notifN=0;
let F={q:'',ports:new Set(),risks:new Set(),ctys:new Set(),svcs:new Set(),cve:false,noauth:false};
let currentDetailIP=null;
const $=id=>document.getElementById(id);

// ── Map ──
const map = L.map('map',{
  center:[20,0], zoom:2,
  zoomControl:false,
  attributionControl:false,
});
L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',{
  subdomains:'abcd', maxZoom:19
}).addTo(map);
L.control.zoom({position:'bottomright'}).addTo(map);

function riskColor(r){
  return {critico:'#ff0033',alto:'#ff7700',medio:'#ffbb00',baixo:'#00ffb3'}[r]||'#00dcff';
}

function makeMarkerIcon(risk, score){
  const c = riskColor(risk);
  const sz = risk==='critico'?14:risk==='alto'?12:risk==='medio'?10:8;
  const glow = risk==='critico'?`0 0 12px ${c},0 0 24px ${c}`:`0 0 8px ${c}`;
  return L.divIcon({
    className:'',
    html:`<div style="width:${sz}px;height:${sz}px;border-radius:50%;background:${c};
      box-shadow:${glow};border:1.5px solid rgba(255,255,255,.3);
      ${risk==='critico'?'animation:blink-r 1s infinite':''}"></div>`,
    iconSize:[sz,sz], iconAnchor:[sz/2,sz/2]
  });
}

function addMkr(d){
  if(!d.latitude||!d.longitude) return;
  const key=d.ip+'_'+d.porta;
  if(mkrs[key]) return;
  const m = L.marker([d.latitude,d.longitude], {icon:makeMarkerIcon(d.risco, d.risco)});
  m.bindPopup(`
    <div style="min-width:180px">
      <b style="color:#00dcff;font-size:12px">${e(d.ip)}</b>
      ${d.label?`<div style="color:#3a5870;font-size:9px;margin-top:2px">${e(d.label)}</div>`:''}
      <div style="margin-top:6px;color:#9abccc">
        ${e(d.icon||'')} <b>${e(d.servico)}</b> :${d.porta}
        <span style="float:right;color:${riskColor(d.risco)}">${d.risco.toUpperCase()}</span>
      </div>
      ${d.version?`<div style="color:#3a5870;font-size:9px;margin-top:3px">${e(String(d.version||'').slice(0,60))}</div>`:''}
      <div style="color:#3a5870;font-size:9px;margin-top:4px">📍 ${e(d.cidade)}, ${e(d.pais)}</div>
      ${d.cve_count?`<div style="color:#ff2255;font-size:9px;margin-top:3px">⚠ ${d.cve_count} CVE finding(s)</div>`:''}
      <div style="margin-top:8px">
        <span onclick="openDetailIP('${e(d.ip)}')"
          style="cursor:pointer;color:#00dcff;font-size:9px;border:1px solid #00dcff;padding:2px 8px;border-radius:2px">
          INTEL REPORT →
        </span>
      </div>
    </div>
  `);
  m.addTo(map);
  mkrs[key]=m;
}

function e(s){
  if(s==null||s===undefined)return '';
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// ── Detail overlay ──
function openDetailIP(ip){
  const devs = all.filter(d=>d.ip===ip);
  if(!devs.length) return;
  const hostData = allHosts.find(h=>h.ip===ip)||{};
  currentDetailIP = ip;
  const d0 = devs[0];

  $('dh-ip').textContent = ip;
  $('dh-label').textContent = (d0.label||'') + (d0.ptr ? ' · '+d0.ptr : '');

  // Risk score
  const score = hostData.risk_score||0;
  const level = hostData.risk_level||'—';
  const scoreColor = score>=70?'var(--crit)':score>=40?'#ff7700':score>=15?'var(--amb)':'var(--grn)';

  // ── OVERVIEW TAB ──
  const totalCVE = devs.reduce((s,r)=>s+(r.cve_count||0),0);
  const noAuthPorts = devs.filter(r=>r.redis_no_auth||r.mongo_no_auth||r.memcached_no_auth||
    r.docker_no_auth||r.postgres_no_auth||r.vnc_no_auth||r.ftp_anonymous==='ALLOWED').length;
  $('dp-overview').innerHTML = `
    <div style="display:flex;align-items:center;gap:16px;padding:14px 18px 12px;
      border-bottom:1px solid var(--bdr);background:rgba(0,0,0,.3)">
      <div style="font-family:var(--disp);font-size:40px;font-weight:900;color:${scoreColor};
        text-shadow:0 0 20px ${scoreColor}">${score}</div>
      <div style="flex:1">
        <div style="font-family:var(--disp);font-size:11px;letter-spacing:2px;
          color:${scoreColor};margin-bottom:6px">${level} RISK</div>
        <div style="height:5px;background:var(--txt3);border-radius:3px;overflow:hidden">
          <div style="width:${score}%;height:100%;background:${scoreColor};border-radius:3px"></div>
        </div>
      </div>
      <div style="text-align:right;font-family:var(--mono);font-size:9px;color:var(--txt2)">
        <div>${devs.length} OPEN PORTS</div>
        <div style="color:${totalCVE?'var(--red)':'var(--grn)'};margin-top:4px">${totalCVE} CVE FINDINGS</div>
        <div style="color:${noAuthPorts?'var(--crit)':'var(--txt2)'};margin-top:4px">${noAuthPorts} NO-AUTH SERVICES</div>
      </div>
    </div>
    <div class="dpane" style="display:block">
      <div class="d-section">
        <div class="d-sec-title">Host Intelligence</div>
        <div class="d-grid">
          ${dfield('IP Address', ip)}
          ${dfield('Hostname/PTR', d0.ptr||'—')}
          ${dfield('OS Fingerprint', d0.os_hint||'—')}
          ${dfield('Label / Entity', d0.label||'—')}
          ${dfield('Country', (d0.pais||'—')+' ('+e(d0.pais_iso||'??')+')')}
          ${dfield('City / Region', (d0.cidade||'—')+(d0.regiao?' · '+d0.regiao:''))}
          ${dfield('ISP / Network', d0.isp||'—')}
          ${dfield('ASN', d0.asn||'—')}
          ${dfield('Timezone', d0.timezone||'—')}
          ${dfield('Last Seen', d0.timestamp||'—')}
          ${dfield('Open Ports', devs.map(r=>':'+r.porta+'('+r.servico+')').join(', '), devs.length>=5?'warn':'')}
          ${dfield('CVE Findings', totalCVE+' findings', totalCVE>0?'danger':'')}
          ${dfield('Unauth. Access', noAuthPorts>0?'⚠ YES – '+noAuthPorts+' service(s)':'None detected', noAuthPorts>0?'danger':'ok')}
        </div>
      </div>
      <div class="d-section">
        <div class="d-sec-title">Services Detected</div>
        <div style="display:flex;flex-wrap:wrap;gap:5px">
          ${devs.map(r=>`<div style="font-family:var(--mono);font-size:9px;padding:4px 8px;
            background:var(--txt3);border:1px solid ${riskColor(r.risco)}40;
            border-radius:3px;color:${riskColor(r.risco)}">${e(r.icon)} :${r.porta} ${e(r.servico)}</div>`).join('')}
        </div>
      </div>
    </div>
  `;

  // ── CVE TAB ──
  let allCVE = [];
  devs.forEach(r=>{
    (r.cve_hints||[]).forEach(c=>allCVE.push({...c, porta:r.porta, servico:r.servico}));
  });
  $('dp-cve').innerHTML = allCVE.length ? `
    <div style="padding:12px 0 6px 18px;font-family:var(--mono);font-size:9px;
      color:var(--txt2);letter-spacing:1px">${allCVE.length} FINDING(S) DETECTED</div>
    <table class="cve-table" style="margin:0 18px;width:calc(100% - 36px)">
      <tr><th>ID</th><th>PORT / SERVICE</th><th>SEVERITY</th><th>DESCRIPTION</th></tr>
      ${allCVE.map(c=>`<tr>
        <td class="cve-id">${e(c.id)}</td>
        <td>:${c.porta} ${e(c.servico)}</td>
        <td class="cve-${e(c.severity)}">${e(c.severity)}</td>
        <td style="color:var(--txt)">${e(c.desc)}</td>
      </tr>`).join('')}
    </table>
  ` : `<div style="padding:30px;text-align:center;font-family:var(--mono);
      font-size:10px;color:var(--grn)">✓ No CVE findings detected</div>`;

  // ── PORTS DETAIL TAB ──
  $('dp-ports').innerHTML = `
    <div id="port-tabs">${devs.map((r,i)=>`
      <div class="ptab risk-${r.risco} ${i===0?'on':''}"
        onclick="switchPortTab(${r.porta})" id="ptab-${r.porta}">
        ${e(r.icon)} :${r.porta} ${e(r.servico)}
      </div>`).join('')}
    </div>
    ${devs.map((r,i)=>portSection(r,i)).join('')}
  `;

  // ── INTEL / OSINT TAB ──
  const w = d0; // whois fields on first entry
  $('dp-intel').innerHTML = `
    <div class="dpane" style="display:block">
      <div class="d-section">
        <div class="d-sec-title">WHOIS / BGP Intelligence</div>
        <div class="d-grid">
          ${dfield('Organization', w.whois_org||w.isp||'—')}
          ${dfield('Company', w.whois_company||'—')}
          ${dfield('Hostname', w.whois_hostname||w.ptr||'—')}
          ${dfield('Abuse Contact', w.whois_abuse||'—')}
          ${dfield('ASN', w.asn||'—')}
          ${dfield('ISP', w.isp||'—')}
          ${dfield('Region', w.regiao||'—')}
          ${dfield('Postal', w.cep||'—')}
          ${dfield('Timezone', w.timezone||w.whois_timezone||'—')}
          ${dfield('Coordinates', w.latitude&&w.longitude?w.latitude+', '+w.longitude:'—')}
        </div>
      </div>
      ${d0.smtp_mta_hostname ? `<div class="d-section">
        <div class="d-sec-title">Mail Infrastructure</div>
        <div class="d-grid">
          ${dfield('MTA Hostname', d0.smtp_mta_hostname||'—')}
          ${dfield('STARTTLS', d0.smtp_starttls?'Supported':'Not supported', d0.smtp_starttls?'ok':'warn')}
          ${dfield('VRFY (User Enum)', d0.smtp_vrfy_enabled?'ENABLED':'Disabled', d0.smtp_vrfy_enabled?'danger':'')}
        </div>
      </div>` : ''}
      ${d0.dns_version ? `<div class="d-section">
        <div class="d-sec-title">DNS Intel</div>
        <div class="d-grid">
          ${dfield('DNS Version', d0.dns_version||'—')}
          ${dfield('Open Resolver', d0.dns_open_resolver?'YES – amplification risk':'No', d0.dns_open_resolver?'danger':'')}
          ${dfield('Recursion', d0.dns_recursive?'Enabled':'Disabled')}
          ${dfield('DNS Hostname', d0.dns_hostname||'—')}
        </div>
      </div>` : ''}
      ${(d0.mongo_databases||[]).length ? `<div class="d-section">
        <div class="d-sec-title">MongoDB – Exposed Databases</div>
        <div style="display:flex;flex-wrap:wrap;gap:4px;padding:0">
          ${(d0.mongo_databases||[]).map(db=>`<span style="font-family:var(--mono);font-size:9px;
            padding:3px 8px;background:rgba(255,0,51,.12);border:1px solid rgba(255,0,51,.3);
            border-radius:3px;color:var(--crit)">${e(db)}</span>`).join('')}
        </div>
      </div>` : ''}
      ${(d0.es_indices||[]).length ? `<div class="d-section">
        <div class="d-sec-title">Elasticsearch – Exposed Indices (${d0.es_indices_count||0})</div>
        <div style="display:flex;flex-wrap:wrap;gap:4px">
          ${(d0.es_indices||[]).map(idx=>`<span style="font-family:var(--mono);font-size:9px;
            padding:3px 8px;background:rgba(255,0,51,.12);border:1px solid rgba(255,0,51,.3);
            border-radius:3px;color:var(--crit)">${e(idx)}</span>`).join('')}
        </div>
      </div>` : ''}
      ${d0.ldap_contexts&&(d0.ldap_contexts||[]).length ? `<div class="d-section">
        <div class="d-sec-title">LDAP – Directory Naming Contexts</div>
        <div style="font-family:var(--mono);font-size:9px;color:var(--amb)">
          ${(d0.ldap_contexts||[]).map(c=>`<div>${e(c)}</div>`).join('')}
        </div>
      </div>` : ''}
      ${d0.snmp_community ? `<div class="d-section">
        <div class="d-sec-title">SNMP Intelligence</div>
        <div class="d-grid">
          ${dfield('Community String', d0.snmp_community, 'danger')}
          ${dfield('sysDescr', d0.snmp_sysdescr||'—')}
        </div>
      </div>` : ''}
    </div>
  `;

  // ── TLS TAB ──
  const tlsPorts = devs.filter(r=>r.tls_version||r.cert_cn);
  $('dp-tls').innerHTML = tlsPorts.length ? tlsPorts.map(r=>`
    <div class="d-section" style="padding:14px 18px 0">
      <div class="d-sec-title">TLS on :${r.porta} ${e(r.servico)}</div>
      <div class="d-grid">
        ${dfield('TLS Version', r.tls_version||'—', r.tls_deprecated?'danger':'ok')}
        ${dfield('Cipher Suite', r.cipher_name||'—', r.cipher_weak?'danger':'')}
        ${dfield('Cipher Bits', r.cipher_bits?r.cipher_bits+' bits':'—')}
        ${dfield('Weak Cipher', r.cipher_weak?'⚠ YES':'No', r.cipher_weak?'danger':'')}
        ${dfield('TLS Deprecated', r.tls_deprecated?'⚠ YES ('+r.tls_version+')':'No', r.tls_deprecated?'danger':'')}
        ${dfield('Certificate CN', r.cert_cn||'—')}
        ${dfield('Org', r.cert_org||'—')}
        ${dfield('Issuer', r.issuer_org||'—')}
        ${dfield('Issuer CN', r.issuer_cn||'—')}
        ${dfield('Not Before', r.cert_not_before||'—')}
        ${dfield('Not After', r.cert_not_after||'—')}
        ${dfield('Days Left', r.cert_days_left!==''&&r.cert_days_left!==undefined?r.cert_days_left+' days':'—',
          r.cert_expired?'danger':r.cert_expiring?'warn':'')}
        ${dfield('Expired', r.cert_expired?'⚠ YES – EXPIRED':'No', r.cert_expired?'danger':'')}
        ${dfield('Self-Signed', r.cert_self_signed?'⚠ YES':'No', r.cert_self_signed?'warn':'')}
        ${dfield('SANs Count', r.cert_sans_count||'—')}
        ${r.cert_sans&&r.cert_sans.length?dfield('SANs', (r.cert_sans||[]).slice(0,8).join(', ')):''}
      </div>
    </div>
  `).join('') : `<div style="padding:30px;text-align:center;font-family:var(--mono);
    font-size:10px;color:var(--txt2)">No TLS data for this host</div>`;

  $('detail-overlay').classList.add('open');
  // switch to first tab
  switchDTab(document.querySelector('.dtab[data-dp="overview"]'), 'overview');
}

function dfield(key, val, cls=''){
  return `<div class="d-field ${cls}">
    <div class="d-key">${e(key)}</div>
    <div class="d-val">${e(String(val||'—'))}</div>
  </div>`;
}

function portSection(r, i){
  const fields = [];
  if(r.version) fields.push(['Version/Banner', r.version]);
  if(r.http_status) fields.push(['HTTP Status', r.http_status+' '+e(r.http_status_msg||'')]);
  if(r.http_title) fields.push(['Page Title', r.http_title]);
  if(r.server) fields.push(['Server Header', r.server]);
  if(r.x_powered_by) fields.push(['X-Powered-By', r.x_powered_by]);
  if(r.cors) fields.push(['CORS', r.cors]);
  if((r.technologies||[]).length) fields.push(['Technologies', (r.technologies||[]).join(', ')]);
  if((r.missing_sec_headers||[]).length) fields.push(['Missing Sec Headers ⚠', (r.missing_sec_headers||[]).join(', ')]);
  if(r.ssh_vendor) fields.push(['SSH Vendor', r.ssh_vendor]);
  if(r.ssh_openssh_version) fields.push(['OpenSSH Version', r.ssh_openssh_version]);
  if((r.ssh_weak_kex||[]).length) fields.push(['Weak KEX ⚠', (r.ssh_weak_kex||[]).join(', ')]);
  if(r.ftp_anonymous) fields.push(['FTP Anonymous', r.ftp_anonymous]);
  if(r.mysql_ssl!=='') fields.push(['MySQL SSL', r.mysql_ssl?'Supported':'Not supported']);
  if(r.postgres_auth) fields.push(['PostgreSQL Auth', r.postgres_auth]);
  if(r.smb_dialect) fields.push(['SMB Dialect', r.smb_dialect]);
  if(r.smb_v1_vulnerable) fields.push(['EternalBlue Vector ⚠', 'SMBv1 DETECTED']);
  if(r.vnc_security&&r.vnc_security.length) fields.push(['VNC Security', (r.vnc_security||[]).join(', ')]);
  if(r.rdp_cert_cn) fields.push(['RDP Certificate', r.rdp_cert_cn]);
  if(r.rdp_nla) fields.push(['NLA Required', 'Yes']);
  if(r.snmp_community) fields.push(['SNMP Community ⚠', r.snmp_community]);
  if(r.es_cluster) fields.push(['ES Cluster', r.es_cluster]);
  if((r.es_indices||[]).length) fields.push(['ES Indices ('+r.es_indices_count+')', (r.es_indices||[]).slice(0,5).join(', ')]);
  if((r.mongo_databases||[]).length) fields.push(['MongoDB DBs ⚠', (r.mongo_databases||[]).join(', ')]);
  if(r.zookeeper_mode) fields.push(['Zookeeper Mode', r.zookeeper_mode]);
  if(r.telnet_device) fields.push(['Device Type', r.telnet_device]);
  if(r.banner_raw) fields.push(['Raw Banner', (r.banner_raw||'').slice(0,200)]);
  return `<div class="port-section ${i===0?'on':''}" id="port-sec-${r.porta}">
    <div class="d-section">
      <div class="d-sec-title" style="display:flex;justify-content:space-between">
        <span>${e(r.icon)} Port ${r.porta} — ${e(r.servico)}</span>
        <span style="color:${riskColor(r.risco)};font-size:9px">${r.risco.toUpperCase()}</span>
      </div>
      <div class="d-grid">
        ${dfield('Description', r.descricao)}
        ${dfield('Risk Level', r.risco.toUpperCase(), r.risco)}
        ${fields.map(([k,v])=>dfield(k,v, k.includes('⚠')?'danger':'')).join('')}
      </div>
    </div>
  </div>`;
}

function switchPortTab(port){
  document.querySelectorAll('.ptab').forEach(t=>t.classList.remove('on'));
  document.querySelectorAll('.port-section').forEach(s=>s.classList.remove('on'));
  const ptab = document.getElementById('ptab-'+port);
  const psec = document.getElementById('port-sec-'+port);
  if(ptab) ptab.classList.add('on');
  if(psec) psec.classList.add('on');
}

function switchDTab(el, dpName){
  document.querySelectorAll('.dtab').forEach(t=>t.classList.remove('on'));
  document.querySelectorAll('.dpane').forEach(p=>p.classList.remove('on'));
  if(el) el.classList.add('on');
  const dp = $('dp-'+dpName);
  if(dp) dp.classList.add('on');
}

function closeDetail(){
  $('detail-overlay').classList.remove('open');
  currentDetailIP = null;
}
document.addEventListener('keydown',ev=>{if(ev.key==='Escape')closeDetail()});
$('detail-overlay').addEventListener('click',ev=>{if(ev.target===$('detail-overlay'))closeDetail()});

// ── Card builder ──
function mkCard(d){
  const inf = d.version||d.http_title||d.server||d.cert_cn||'';
  const cveStr = d.cve_count ? `<div class="dc-cve">⚠ ${d.cve_count} CVE finding(s)</div>` : '';
  const noauth = (d.redis_no_auth||d.mongo_no_auth||d.memcached_no_auth||
    d.docker_no_auth||d.postgres_no_auth||d.vnc_no_auth||d.ftp_anonymous==='ALLOWED');
  const scoreColor = riskColor(d.risco);
  return `<div class="dc" onclick="openDetailIP('${e(d.ip)}')">
    <div class="dc-top">
      <span class="dc-ip">${e(d.ip)}</span>
      <span class="dc-t">${d.timestamp||''}</span>
    </div>
    ${d.label?`<div class="dc-lbl">↳ ${e(d.label)}</div>`:''}
    <div class="dc-bdg">
      <span class="bdg b-p">:${d.porta}</span>
      <span class="bdg b-s">${e(d.icon||'')} ${e(d.servico)}</span>
      <span class="bdg b-${d.risco}">${d.risco.toUpperCase()}</span>
      ${noauth?'<span class="bdg" style="background:rgba(255,0,51,.18);color:#ff6680">NO-AUTH</span>':''}
    </div>
    <div class="dc-loc">📍 ${e(d.cidade)}, ${e(d.pais)}${d.pais_iso?' ('+e(d.pais_iso)+')':''}</div>
    ${cveStr}
    ${inf?`<div class="dc-inf">${e(String(inf).slice(0,80))}</div>`:''}
  </div>`;
}

function mkHostCard(h){
  const scoreColor = h.risk_score>=70?'var(--crit)':h.risk_score>=40?'#ff7700':
                     h.risk_score>=15?'var(--amb)':'var(--grn)';
  return `<div class="hc" onclick="openDetailIP('${e(h.ip)}')">
    <div class="hc-top">
      <span class="hc-ip">${e(h.ip)}</span>
      <span class="hc-score" style="color:${scoreColor}">${h.risk_level} [${h.risk_score}]</span>
    </div>
    ${h.label?`<div class="hc-meta">↳ ${e(h.label)}</div>`:''}
    <div class="hc-meta">📍 ${e(h.cidade||'—')}, ${e(h.pais||'—')} · ${e(h.isp||h.whois_org||'—')}</div>
    <div class="hc-ports">
      ${(h.open_ports||[]).map((p,i)=>`<span class="hc-p">:${p} ${e((h.services||[])[i]||'')}</span>`).join('')}
    </div>
    ${h.cve_total?`<div style="font-family:var(--mono);font-size:9px;color:var(--red)">⚠ ${h.cve_total} CVE findings</div>`:''}
  </div>`;
}

function applyF(){
  F.q = $('fq').value.toLowerCase();
  const vis = all.filter(d=>{
    if(F.q){
      const h=(d.ip+d.pais+d.cidade+d.servico+d.label+d.version+d.banner_raw+
               d.ptr+d.cert_cn+d.http_title+d.whois_org+(d.cve_hints||[]).map(c=>c.id).join(' ')).toLowerCase();
      if(!h.includes(F.q)) return false;
    }
    if(F.ports.size&&!F.ports.has(String(d.porta))) return false;
    if(F.risks.size&&!F.risks.has(d.risco)) return false;
    if(F.ctys.size&&!F.ctys.has(d.pais)) return false;
    if(F.svcs.size&&!F.svcs.has(d.servico)) return false;
    if(F.cve&&!(d.cve_count>0)) return false;
    if(F.noauth&&!(d.redis_no_auth||d.mongo_no_auth||d.memcached_no_auth||
       d.docker_no_auth||d.postgres_no_auth||d.vnc_no_auth||d.ftp_anonymous==='ALLOWED')) return false;
    return true;
  });
  $('pane-devices').innerHTML = vis.length ? vis.map(mkCard).join('') : '<div class="nd">No results</div>';
  Object.values(mkrs).forEach(m=>map.removeLayer(m)); mkrs={};
  vis.forEach(addMkr);
}

function toggleCVE(el){
  F.cve = !F.cve; el.classList.toggle('on', F.cve); applyF();
}
function toggleNoAuth(el){
  F.noauth = !F.noauth; el.classList.toggle('on', F.noauth); applyF();
}

function tC(el, type){
  const v = el.dataset[{port:'port',risk:'risk',svc:'svc',country:'country'}[type]||type];
  const s = {port:F.ports,risk:F.risks,svc:F.svcs,country:F.ctys}[type];
  const oc = type==='risk'?'on-'+v:'on';
  if(s.has(v)){s.delete(v);el.classList.remove('on',oc);}else{s.add(v);el.classList.add(oc);}
  applyF();
}
function clearF(){
  $('fq').value='';
  F={q:'',ports:new Set(),risks:new Set(),ctys:new Set(),svcs:new Set(),cve:false,noauth:false};
  document.querySelectorAll('.chip').forEach(c=>c.className='chip');
  applyF();
}
function rebuildChips(){
  const ports=[...new Set(all.map(d=>d.porta))].sort((a,b)=>a-b);
  const ctys=[...new Set(all.map(d=>d.pais).filter(Boolean))].sort();
  const svcs=[...new Set(all.map(d=>d.servico).filter(Boolean))].sort();
  $('cp-port').innerHTML=ports.map(p=>`<div class="chip" data-port="${p}" onclick="tC(this,'port')">${p}</div>`).join('');
  $('cp-cty').innerHTML=ctys.map(c=>`<div class="chip" data-country="${e(c)}" onclick="tC(this,'country')">${e(c)}</div>`).join('');
  $('cp-svc').innerHTML=svcs.map(s=>`<div class="chip" data-svc="${e(s)}" onclick="tC(this,'svc')">${e(s)}</div>`).join('');
}

function updateLog(lines){
  const el=$('pane-log');
  lines.slice(logN).forEach(l=>{
    const d=document.createElement('div'); d.className='ll f'; d.textContent=l; el.appendChild(d);
  });
  logN=lines.length; el.scrollTop=el.scrollHeight;
}

function updateNotifs(notifs){
  if(notifs.length===notifN) return;
  $('ne')&&($('ne').style.display='none');
  const el=$('pane-notifs');
  notifs.slice(notifN).forEach(n=>{
    const d=document.createElement('div');
    const isCrit=n.msg.includes('CRÍTICO')||n.msg.includes('☠')||n.msg.includes('🚨');
    d.className='notif'+(isCrit?' crit':'');
    d.innerHTML=`<div class="nm">${e(n.msg)}</div><div class="nk">${n.ts} · ${n.found} ports total</div>`;
    el.insertBefore(d,el.firstChild);
    const tab=document.querySelector('[data-t="notifs"]');
    if(tab){tab.style.color='var(--amb)';setTimeout(()=>{if(!tab.classList.contains('on'))tab.style.color=''},6000);}
  });
  notifN=notifs.length;
}

function switchTab(name){
  document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('on',t.dataset.t===name));
  ['devices','hosts','filters','notifs','log'].forEach(n=>{
    const p=$('pane-'+n);
    if(p) p.classList.toggle('on',n===name);
  });
}
document.querySelectorAll('.tab').forEach(t=>t.addEventListener('click',()=>switchTab(t.dataset.t)));

function updHUD(data){
  $('hl').textContent=(data.log&&data.log.length ? data.log[data.log.length-1] : 'Aguardando...');
}
function updCIP(ip){$('ph-cip').textContent = ip ? '⟶ '+ip : '⟶ —'}

function updRadar(devs){
  document.querySelectorAll('.rdot').forEach(d=>d.remove());
  devs.slice(-20).forEach(d=>{
    if(!d.latitude||!d.longitude) return;
    const radar=$('radar-wrap');
    if(!radar) return;
    const r=radar.querySelector('#radar');
    if(!r) return;
    const x=40+(d.longitude/180)*34, y=40-(d.latitude/90)*34;
    const dot=document.createElement('div');
    dot.className='rdot';
    dot.style.cssText=`left:${x}px;top:${y}px;background:${riskColor(d.risco)};box-shadow:0 0 5px ${riskColor(d.risco)}`;
    r.appendChild(dot);
  });
}

// ── Export ──
function exCSV(){
  const vis=all.filter(d=>{
    if(F.q){const h=(d.ip+d.pais+d.cidade+d.servico).toLowerCase();if(!h.includes(F.q))return false;}
    if(F.ports.size&&!F.ports.has(String(d.porta)))return false;
    if(F.risks.size&&!F.risks.has(d.risco))return false;
    return true;
  });
  const cols=['ip','label','porta','servico','risco','version','http_title','server',
    'technologies','tls_version','cert_cn','cert_org','cert_days_left','cert_expired',
    'dns_version','dns_open_resolver','ssh_software','ftp_anonymous','smb_version','smb_v1_vulnerable',
    'redis_no_auth','mongo_no_auth','memcached_no_auth','docker_no_auth','snmp_community',
    'cve_count','ptr','os_hint','whois_org','latitude','longitude','pais','cidade','isp','timestamp'];
  const csv=[cols.join(','),...vis.map(d=>cols.map(c=>{
    const v=Array.isArray(d[c])?(d[c]).join(';'):(d[c]??'');
    return `"${String(v).replace(/"/g,'""')}"`;
  }).join(','))].join('\n');
  dl(csv,'netscope_v5_export.csv','text/csv');
}
function exJSON(){dl(JSON.stringify(all,null,2),'netscope_v5_data.json','application/json')}
function exHTML(){dl(document.documentElement.outerHTML,'netscope_v5_map.html','text/html')}
function exReport(){
  const date=new Date().toISOString().slice(0,19).replace('T',' ');
  const crit=all.filter(d=>d.risco==='critico').length;
  const alto=all.filter(d=>d.risco==='alto').length;
  const cveTotal=all.reduce((s,d)=>s+(d.cve_count||0),0);
  const noAuthHosts=[...new Set(all.filter(d=>d.redis_no_auth||d.mongo_no_auth||
    d.memcached_no_auth||d.docker_no_auth||d.postgres_no_auth||
    d.vnc_no_auth||d.ftp_anonymous==='ALLOWED').map(d=>d.ip))];

  const topHosts = allHosts.sort((a,b)=>(b.risk_score||0)-(a.risk_score||0)).slice(0,10);
  const allCVEs = [];
  all.forEach(d=>(d.cve_hints||[]).forEach(c=>allCVEs.push({...c,ip:d.ip,porta:d.porta,servico:d.servico})));

  const html=`<!DOCTYPE html><html><head><meta charset="UTF-8">
  <title>NETSCOPE v5 – Intelligence Report – ${date}</title>
  <style>
    body{background:#020408;color:#9abccc;font-family:'Courier New',monospace;padding:40px;max-width:1100px;margin:0 auto}
    h1{color:#00dcff;font-size:24px;letter-spacing:4px;margin-bottom:4px}
    h2{color:#00dcff;font-size:13px;letter-spacing:3px;border-bottom:1px solid #0a2030;padding-bottom:6px;margin:28px 0 14px}
    .meta{color:#3a5870;font-size:11px;margin-bottom:30px}
    .stat-row{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:28px}
    .stat{background:#050a10;padding:14px;border:1px solid #0a2030;text-align:center;border-radius:3px}
    .stat-n{font-size:28px;font-weight:700}
    .stat-l{font-size:9px;letter-spacing:2px;color:#3a5870;margin-top:4px}
    .t-crit{color:#ff0033}.t-alto{color:#ff7700}.t-med{color:#ffbb00}.t-ok{color:#00ffb3}
    table{width:100%;border-collapse:collapse;margin-bottom:20px}
    th{font-size:9px;letter-spacing:1.5px;color:#3a5870;border-bottom:1px solid #0a2030;padding:6px 10px;text-align:left}
    td{font-size:10px;padding:7px 10px;border-bottom:1px solid rgba(0,220,255,.06)}
    tr:hover td{background:rgba(0,220,255,.03)}
    .badge{padding:2px 6px;border-radius:3px;font-size:9px}
    .bc{background:rgba(255,0,51,.2);color:#ff0033}
    .ba{background:rgba(255,119,0,.18);color:#ff7700}
    .bm{background:rgba(255,187,0,.15);color:#ffbb00}
    .bb{background:rgba(0,255,179,.1);color:#00ffb3}
    .ip{color:#00dcff;font-weight:700}
    footer{color:#1e2e3a;font-size:9px;margin-top:40px;text-align:center;letter-spacing:1px}
  </style></head><body>
  <h1>NETSCOPE v5</h1>
  <div>SIGINT · NETWORK INTELLIGENCE REPORT</div>
  <div class="meta">Generated: ${date} UTC · Ports scanned: ${all.length>0?all[0].porta:'—'} range · Total findings: ${all.length}</div>

  <h2>EXECUTIVE SUMMARY</h2>
  <div class="stat-row">
    <div class="stat"><div class="stat-n" style="color:#00dcff">${allHosts.length}</div><div class="stat-l">HOSTS SCANNED</div></div>
    <div class="stat"><div class="stat-n t-ok">${all.length}</div><div class="stat-l">OPEN PORTS</div></div>
    <div class="stat"><div class="stat-n t-crit">${crit}</div><div class="stat-l">CRITICAL PORTS</div></div>
    <div class="stat"><div class="stat-n t-crit">${cveTotal}</div><div class="stat-l">CVE FINDINGS</div></div>
  </div>

  ${noAuthHosts.length?`<h2>⚠ UNAUTHENTICATED ACCESS DETECTED (${noAuthHosts.length} hosts)</h2>
  <p style="color:#ff2255;font-size:11px;margin-bottom:10px">The following hosts expose services without authentication:</p>
  <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:20px">
    ${noAuthHosts.map(ip=>`<span class="ip" style="background:rgba(255,0,51,.1);padding:4px 10px;border:1px solid rgba(255,0,51,.3);border-radius:3px">${ip}</span>`).join('')}
  </div>`:''}

  ${allCVEs.length?`<h2>CVE / VULNERABILITY FINDINGS (${allCVEs.length})</h2>
  <table>
    <tr><th>HOST</th><th>PORT</th><th>SERVICE</th><th>CVE ID</th><th>SEVERITY</th><th>DESCRIPTION</th></tr>
    ${allCVEs.map(c=>`<tr>
      <td class="ip">${c.ip}</td>
      <td>${c.porta}</td>
      <td>${c.servico}</td>
      <td style="color:#00dcff;font-weight:700">${c.id}</td>
      <td><span class="badge b${c.severity==='CRITICO'?'c':c.severity==='ALTO'?'a':c.severity==='MEDIO'?'m':'b'}">${c.severity}</span></td>
      <td>${c.desc}</td>
    </tr>`).join('')}
  </table>`:''}

  <h2>TOP RISK HOSTS</h2>
  <table>
    <tr><th>IP</th><th>LABEL / ENTITY</th><th>RISK SCORE</th><th>LEVEL</th><th>OPEN PORTS</th><th>CVE</th><th>COUNTRY</th><th>ISP</th></tr>
    ${topHosts.map(h=>`<tr>
      <td class="ip">${h.ip}</td>
      <td>${h.label||'—'}</td>
      <td style="font-weight:700;color:${h.risk_score>=70?'#ff0033':h.risk_score>=40?'#ff7700':'#ffbb00'}">${h.risk_score}</td>
      <td><span class="badge ${h.risk_level==='CRÍTICO'?'bc':h.risk_level==='ALTO'?'ba':'bm'}">${h.risk_level}</span></td>
      <td>${(h.open_ports||[]).join(', ')}</td>
      <td>${h.cve_total||0}</td>
      <td>${h.pais||'—'}</td>
      <td>${h.isp||h.whois_org||'—'}</td>
    </tr>`).join('')}
  </table>

  <h2>FULL PORT FINDINGS</h2>
  <table>
    <tr><th>IP</th><th>PORT</th><th>SERVICE</th><th>RISK</th><th>VERSION</th><th>COUNTRY</th><th>CVE</th></tr>
    ${all.sort((a,b)=>{const rs={critico:4,alto:3,medio:2,baixo:1};return (rs[b.risco]||0)-(rs[a.risco]||0)}).map(d=>`<tr>
      <td class="ip">${d.ip}</td>
      <td>${d.porta}</td>
      <td>${d.icon||''} ${d.servico}</td>
      <td><span class="badge ${d.risco==='critico'?'bc':d.risco==='alto'?'ba':d.risco==='medio'?'bm':'bb'}">${d.risco.toUpperCase()}</span></td>
      <td>${String(d.version||'').slice(0,60)||'—'}</td>
      <td>${d.pais||'—'}</td>
      <td>${d.cve_count>0?`<span style="color:#ff2255">⚠ ${d.cve_count}</span>`:'—'}</td>
    </tr>`).join('')}
  </table>

  <footer>NETSCOPE v5.0 · SIGINT Network Intelligence Platform · CONFIDENTIAL</footer>
  </body></html>`;
  dl(html,'netscope_v5_report.html','text/html');
}

function dl(c,n,m){
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([c],{type:m}));
  a.download=n; a.click();
}

// Resize panel
(function(){
  const rh=$('rh'),panel=$('panel');let drag=false,sx,sw;
  rh.addEventListener('mousedown',ev=>{drag=true;sx=ev.clientX;sw=panel.offsetWidth;document.body.style.userSelect='none'});
  document.addEventListener('mousemove',ev=>{if(!drag)return;panel.style.width=Math.max(300,Math.min(700,sw-(ev.clientX-sx)))+'px';map.invalidateSize()});
  document.addEventListener('mouseup',()=>{drag=false;document.body.style.userSelect=''});
})();

// ── POLL ──
async function poll(){
  try{
    const res=await fetch('scan_live.json?_='+Date.now());
    if(!res.ok){setTimeout(poll,2000);return;}
    const data=await res.json();
    const devs=data.devices||[];
    const hosts=data.hosts||[];
    const high=devs.filter(d=>d.risco==='alto'||d.risco==='critico').length;
    const crit=devs.filter(d=>d.risco==='critico').length;
    $('sv-t').textContent=data.total;
    $('sv-f').textContent=data.found;
    $('sv-r').textContent=high;
    $('sv-c').textContent=crit;
    const pct=data.total?Math.round(data.done/data.total*100):0;
    $('prog-fill').style.width=pct+'%';
    $('pp').textContent=pct+'%';
    $('pl').textContent=data.running?`SCANNING ${data.done}/${data.total}`:'SCAN COMPLETE';
    updCIP(data.current_ip||'');
    $('sdot').classList.toggle('idle',!data.running);
    updHUD(data);
    updateLog(data.log||[]);
    updateNotifs(data.notifs||[]);
    if(devs.length!==all.length){
      all=devs;
      allHosts=hosts;
      rebuildChips(); applyF(); updRadar(all);
      $('pane-hosts').innerHTML=hosts.length?[...hosts].sort((a,b)=>(b.risk_score||0)-(a.risk_score||0)).map(mkHostCard).join(''):'';
      if(!mapMoved){const f=all.find(d=>d.latitude);if(f){mapMoved=true;map.flyTo([f.latitude,f.longitude],3,{duration:2.5});}}
      // refresh detail if open
      if(currentDetailIP) openDetailIP(currentDetailIP);
    } else if(hosts.length!==allHosts.length){
      allHosts=hosts;
      $('pane-hosts').innerHTML=hosts.length?[...hosts].sort((a,b)=>(b.risk_score||0)-(a.risk_score||0)).map(mkHostCard).join(''):'';
    }
    setTimeout(poll,data.running?700:3000);
  }catch{setTimeout(poll,2000);}
}
poll();
</script>
</body>
</html>"""

if __name__ == "__main__":
    menu()
    input("\nPressione Enter para fechar...")
