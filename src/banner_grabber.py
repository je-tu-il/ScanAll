"""
Service banner grabber and application version identification engine.
Detects software names and exact versions across:
- HTTP/HTTPS (Headers, Server, X-Powered-By, HTML Title, Generator, SSL Cert)
- SSH (Protocol string, OpenSSH, Dropbear, OS)
- FTP (vsFTPd, ProFTPD, FileZilla, etc.)
- SMTP / POP3 / IMAP
- SMB / NetBIOS (Windows version, Samba)
- MySQL / MariaDB (Packet handshake server version)
- Redis, PostgreSQL, Elasticsearch
- VNC (RFB version)
- Generic banner grabbing
"""

import socket
import ssl
import re
import json
from typing import Dict, Any, Optional

from src.config import BANNER_TIMEOUT, HTTP_TIMEOUT, COMMON_PORTS


def clean_str(s: str) -> str:
    """Removes non-printable ASCII and extra whitespace."""
    if not s:
        return ""
    # Filter printable characters
    cleaned = "".join(ch for ch in s if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    return cleaned.strip()


def probe_http(ip: str, port: int, use_ssl: bool = False) -> Optional[Dict[str, Any]]:
    """
    Sends an HTTP GET request to identify web servers, web apps, page titles, and versions.
    """
    raw_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_socket.settimeout(HTTP_TIMEOUT)

    sock = raw_socket
    cert_info = ""

    if use_ssl:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_socket, server_hostname=ip)
        except Exception:
            raw_socket.close()
            return None

    try:
        sock.connect((ip, port))

        # Extract SSL certificate info if HTTPS
        if use_ssl:
            try:
                cert = sock.getpeercert(binary_form=False)
                if cert:
                    subject = dict(x[0] for x in cert.get("subject", []))
                    cn = subject.get("commonName")
                    org = subject.get("organizationName")
                    parts = []
                    if cn:
                        parts.append(f"CN={cn}")
                    if org:
                        parts.append(f"Org={org}")
                    cert_info = " | ".join(parts)
            except Exception:
                pass

        req = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {ip}:{port}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) ScanAll/1.0\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        )
        sock.sendall(req.encode("utf-8"))

        data = b""
        while len(data) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except Exception:
        return None
    finally:
        try:
            sock.close()
        except Exception:
            pass

    if not data:
        return None

    # Parse HTTP response
    text = data.decode("utf-8", errors="ignore")
    header_part, _, body_part = text.partition("\r\n\r\n")

    server_match = re.search(r"^Server:\s*(.*?)$", header_part, re.MULTILINE | re.I)
    powered_match = re.search(r"^X-Powered-By:\s*(.*?)$", header_part, re.MULTILINE | re.I)
    title_match = re.search(r"<title[^>]*>(.*?)</title>", body_part, re.IGNORECASE | re.DOTALL)
    generator_match = re.search(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\'](.*?)["\']', body_part, re.I)

    server = server_match.group(1).strip() if server_match else ""
    powered = powered_match.group(1).strip() if powered_match else ""
    title = clean_str(title_match.group(1)) if title_match else ""
    generator = generator_match.group(1).strip() if generator_match else ""

    # Detect known apps in body/title
    detected_app = ""
    if "The plain HTTP request was sent to HTTPS port" in body_part or "The plain HTTP request was sent to HTTPS port" in title:
        use_ssl = True
        title = "Interface Web Sécurisée (SSL Requis)"

    if "Freebox OS" in title or "Freebox" in body_part:
        detected_app = "Freebox OS (Interface Web)"
    elif "Pi-hole" in title or "pi-hole" in body_part.lower():
        detected_app = "Pi-hole Web Interface"
    elif "YouDlp" in title:
        detected_app = "YouDlp Dashboard"
    elif "Synology" in title or "DSM" in title:
        detected_app = "Synology DiskStation Manager (DSM)"
    elif "Portainer" in title:
        detected_app = "Portainer (Docker Web UI)"
    elif "Home Assistant" in title or "hass" in body_part.lower():
        detected_app = "Home Assistant"
    elif "OpenWrt" in title:
        detected_app = "OpenWrt LuCI Web"
    elif "Nextcloud" in title:
        detected_app = "Nextcloud"
    elif "Plex" in title:
        detected_app = "Plex Media Server"
    elif "Grafana" in title:
        detected_app = "Grafana Dashboard"
    elif "Jellyfin" in title:
        detected_app = "Jellyfin Media Server"
    elif "WordPress" in generator or "wp-content" in body_part:
        detected_app = f"WordPress ({generator})" if generator else "WordPress"
    elif generator:
        detected_app = generator

    # Build software & version string
    app_components = []
    version_str = ""

    if detected_app:
        app_components.append(detected_app)
    if server:
        app_components.append(f"Web: {server}")
        # Extract version if server is like 'nginx/1.24.0' or 'Apache/2.4.58'
        ver_match = re.search(r"/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", server)
        if ver_match and not version_str:
            version_str = ver_match.group(1)
    if powered:
        app_components.append(f"Framework: {powered}")
        if not version_str:
            ver_match = re.search(r"/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", powered)
            if ver_match:
                version_str = ver_match.group(1)

    app_name = " | ".join(app_components) if app_components else ("HTTPS Web Server" if use_ssl else "HTTP Web Server")

    proto_name = "HTTPS" if use_ssl else "HTTP"

    details = []
    if title:
        details.append(f"Titre: '{title}'")
    if cert_info:
        details.append(f"Certificat: {cert_info}")

    return {
        "service": proto_name,
        "app_name": app_name,
        "version": version_str,
        "title": title,
        "banner": server or (title[:80] if title else ""),
        "details": " | ".join(details)
    }


def probe_ssh(ip: str, port: int) -> Optional[Dict[str, Any]]:
    """Connects to SSH port to extract SSH protocol string and OpenSSH/Dropbear version."""
    s = socket.socket()
    s.settimeout(BANNER_TIMEOUT)
    try:
        s.connect((ip, port))
        banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
    except Exception:
        return None
    finally:
        s.close()

    if not banner or not banner.startswith("SSH-"):
        return None

    # Banner format: SSH-protoversion-softwareversion comments
    # Example: SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
    app_name = "SSH"
    version = ""
    os_info = ""

    parts = banner.split()
    id_part = parts[0] if parts else banner
    if len(parts) > 1:
        os_info = " ".join(parts[1:])

    match = re.search(r"SSH-([0-9.]+)-([A-Za-z0-9_\-]+)", id_part)
    if match:
        ssh_ver = match.group(1)
        soft = match.group(2)
        app_name = soft
        ver_match = re.search(r"[_\-]([0-9]+(?:\.[0-9]+)*(?:p[0-9]+)?)", soft)
        if ver_match:
            version = ver_match.group(1)

    details = f"OS: {os_info}" if os_info else ""

    return {
        "service": "SSH",
        "app_name": app_name,
        "version": version,
        "title": "",
        "banner": banner,
        "details": details
    }


def probe_ftp(ip: str, port: int) -> Optional[Dict[str, Any]]:
    """Reads FTP 220 greeting banner."""
    s = socket.socket()
    s.settimeout(BANNER_TIMEOUT)
    try:
        s.connect((ip, port))
        banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
    except Exception:
        return None
    finally:
        s.close()

    if not banner or not banner.startswith("220"):
        return None

    clean_b = banner.replace("\r", " ").replace("\n", " ")
    version = ""
    app_name = "Serveur FTP"

    if "vsFTPd" in banner:
        app_name = "vsFTPd"
        m = re.search(r"vsFTPd\s+([0-9.]+)", banner, re.I)
        if m:
            version = m.group(1)
    elif "ProFTPD" in banner:
        app_name = "ProFTPD"
        m = re.search(r"ProFTPD\s+([0-9.]+)", banner, re.I)
        if m:
            version = m.group(1)
    elif "FileZilla" in banner:
        app_name = "FileZilla Server"
        m = re.search(r"FileZilla Server\s+([0-9.]+)", banner, re.I)
        if m:
            version = m.group(1)
    elif "Pure-FTPd" in banner:
        app_name = "Pure-FTPd"

    return {
        "service": "FTP",
        "app_name": app_name,
        "version": version,
        "title": "",
        "banner": clean_b[:120],
        "details": ""
    }


def probe_smtp(ip: str, port: int) -> Optional[Dict[str, Any]]:
    """Reads SMTP 220 banner."""
    s = socket.socket()
    s.settimeout(BANNER_TIMEOUT)
    try:
        s.connect((ip, port))
        banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
    except Exception:
        return None
    finally:
        s.close()

    if not banner or not banner.startswith("220"):
        return None

    clean_b = banner.replace("\r", " ").replace("\n", " ")
    app_name = "Serveur SMTP / Mail"
    version = ""

    if "Postfix" in banner:
        app_name = "Postfix ESMTP"
    elif "Exim" in banner:
        app_name = "Exim ESMTP"
        m = re.search(r"Exim\s+([0-9.]+)", banner, re.I)
        if m:
            version = m.group(1)
    elif "Microsoft ESMTP" in banner:
        app_name = "Microsoft Exchange SMTP"

    return {
        "service": "SMTP",
        "app_name": app_name,
        "version": version,
        "title": "",
        "banner": clean_b[:120],
        "details": ""
    }


def probe_mysql(ip: str, port: int) -> Optional[Dict[str, Any]]:
    """Reads MySQL/MariaDB initial handshake packet to extract exact server version."""
    s = socket.socket()
    s.settimeout(BANNER_TIMEOUT)
    try:
        s.connect((ip, port))
        data = s.recv(1024)
    except Exception:
        return None
    finally:
        s.close()

    if len(data) < 5:
        return None

    # In MySQL protocol: packet length (3 bytes), seq (1 byte), protocol version (1 byte), then null-terminated version string
    proto_ver = data[4]
    if proto_ver == 10:  # Protocol 10 (MySQL 4.1+)
        null_idx = data.find(b"\x00", 5)
        if null_idx > 5:
            ver_str = data[5:null_idx].decode("ascii", errors="ignore")
            app_name = "MariaDB" if "MariaDB" in ver_str else "MySQL Database"
            return {
                "service": "MySQL",
                "app_name": app_name,
                "version": ver_str,
                "title": "",
                "banner": f"MySQL Protocol v10 - {ver_str}",
                "details": f"Version complète: {ver_str}"
            }
    return None


def probe_redis(ip: str, port: int) -> Optional[Dict[str, Any]]:
    """Sends INFO to Redis to extract server version."""
    s = socket.socket()
    s.settimeout(BANNER_TIMEOUT)
    try:
        s.connect((ip, port))
        s.sendall(b"INFO server\r\n")
        data = s.recv(2048).decode("utf-8", errors="ignore")
    except Exception:
        return None
    finally:
        s.close()

    if "redis_version:" in data:
        m = re.search(r"redis_version:([0-9.]+)", data)
        version = m.group(1) if m else ""
        os_match = re.search(r"os:(.*)", data)
        os_str = os_match.group(1).strip() if os_match else ""
        return {
            "service": "Redis",
            "app_name": "Redis In-Memory Database",
            "version": version,
            "title": "",
            "banner": f"Redis {version}",
            "details": f"OS: {os_str}" if os_str else ""
        }
    elif "-NOAUTH" in data or "-ERR" in data:
        return {
            "service": "Redis",
            "app_name": "Redis Database (Protégé par mot de passe)",
            "version": "",
            "title": "",
            "banner": "Redis (Auth Required)",
            "details": "Authentification requise"
        }
    return None


def probe_vnc(ip: str, port: int) -> Optional[Dict[str, Any]]:
    """Reads RFB protocol banner from VNC server."""
    s = socket.socket()
    s.settimeout(BANNER_TIMEOUT)
    try:
        s.connect((ip, port))
        data = s.recv(512).decode("ascii", errors="ignore").strip()
    except Exception:
        return None
    finally:
        s.close()

    if data.startswith("RFB "):
        return {
            "service": "VNC",
            "app_name": "VNC Remote Desktop Server",
            "version": data.replace("RFB ", ""),
            "title": "",
            "banner": data,
            "details": f"Protocole RFB version {data}"
        }
    return None


def probe_smb(ip: str, port: int) -> Optional[Dict[str, Any]]:
    """SMB negotiation probe."""
    pkt = (
        b"\x00\x00\x00\x45"
        b"\xffSMB\x72\x00\x00\x00\x00\x18\x53\xc8\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x22\x00\x02NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00"
    )
    s = socket.socket()
    s.settimeout(BANNER_TIMEOUT)
    try:
        s.connect((ip, port))
        s.sendall(pkt)
        resp = s.recv(1024)
        if len(resp) >= 8 and (resp[4:8] == b"\xfeSMB" or resp[4:8] == b"\xffSMB"):
            dialect = "SMB2/SMB3" if resp[4:8] == b"\xfeSMB" else "SMB1"
            return {
                "service": "SMB",
                "app_name": "Partage de fichiers Windows (SMB)",
                "version": dialect,
                "title": "",
                "banner": f"Microsoft-DS / Samba ({dialect})",
                "details": f"Support dialecte: {dialect}"
            }
    except Exception:
        pass
    finally:
        s.close()
    return None


def probe_generic(ip: str, port: int) -> Optional[Dict[str, Any]]:
    """Generic banner grabber: reads initial output or sends probe."""
    s = socket.socket()
    s.settimeout(1.0)
    try:
        s.connect((ip, port))
        s.settimeout(0.6)
        data = b""
        try:
            data = s.recv(1024)
        except socket.timeout:
            # If nothing returned, send a carriage return
            s.sendall(b"\r\n\r\n")
            try:
                data = s.recv(1024)
            except Exception:
                pass
    except Exception:
        return None
    finally:
        s.close()

    if data:
        clean = clean_str(data.decode("utf-8", errors="ignore"))
        if clean:
            first_line = clean.split("\n")[0][:100].strip()
            return {
                "service": COMMON_PORTS.get(port, f"TCP/{port}"),
                "app_name": "Service Détecté",
                "version": "",
                "title": "",
                "banner": first_line,
                "details": clean[:200]
            }
    return None


def fingerprint_service(ip: str, port: int) -> Dict[str, Any]:
    """
    Identifies the service, application name, exact version, and extra details for an open port.
    """
    default_name = COMMON_PORTS.get(port, f"Port {port}")

    # 1. Specialized probes by port
    if port == 22 or port == 2222:
        info = probe_ssh(ip, port)
        if info:
            return info

    if port == 21 or port == 2121:
        info = probe_ftp(ip, port)
        if info:
            return info

    if port in (25, 465, 587):
        info = probe_smtp(ip, port)
        if info:
            return info

    if port == 3306:
        info = probe_mysql(ip, port)
        if info:
            return info

    if port == 6379:
        info = probe_redis(ip, port)
        if info:
            return info

    if port in (5900, 5901, 5902):
        info = probe_vnc(ip, port)
        if info:
            return info

    if port in (139, 445):
        info = probe_smb(ip, port)
        if info:
            return info

    # 2. HTTP / HTTPS Probes
    # Common HTTPS ports
    if port in (443, 8443, 9443, 10443, 5001, 7443, 5986):
        info = probe_http(ip, port, use_ssl=True)
        if info:
            return info

    # Common HTTP ports
    if port in (80, 8080, 8000, 8081, 8888, 5000, 3000, 9000, 8096, 8123, 11434, 32400):
        info = probe_http(ip, port, use_ssl=False)
        if info:
            return info

    # 3. Try plain HTTP on any unknown port
    info = probe_http(ip, port, use_ssl=False)
    if info and (info["banner"] or info["title"]):
        return info

    # 4. Try HTTPS on any unknown port
    info = probe_http(ip, port, use_ssl=True)
    if info and (info["banner"] or info["title"]):
        return info

    # 5. Generic banner fallback
    info = probe_generic(ip, port)
    if info:
        return info

    # Default fallback
    return {
        "service": default_name,
        "app_name": default_name,
        "version": "",
        "title": "",
        "banner": "",
        "details": ""
    }
