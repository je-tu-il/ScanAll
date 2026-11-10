"""
Network interface detection and device discovery engine.
Features:
- Windows native SendARP (ultra-fast, no admin required)
- Multi-interface & CIDR auto-detection
- SSDP / UPnP discovery (reveals smart TVs, media servers, routers)
- NetBIOS & Reverse DNS hostname resolution
"""

import socket
import struct
import ctypes
import ipaddress
import time
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Optional

import psutil

from src.oui_database import get_vendor
from src.config import THREAD_POOL_DISCOVERY

# Windows API for ARP
inet_addr = ctypes.windll.ws2_32.inet_addr
SendARP = ctypes.windll.iphlpapi.SendARP


def get_local_interfaces() -> List[Dict[str, Any]]:
    """
    Detects all active IPv4 interfaces with non-loopback addresses.
    Returns list of dicts: {'name': str, 'ip': str, 'netmask': str, 'cidr': str}
    """
    interfaces = []
    stats = psutil.net_if_stats()

    for iface_name, addrs in psutil.net_if_addrs().items():
        # Check if interface is up
        stat = stats.get(iface_name)
        if stat and not stat.isup:
            continue

        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith("127.") and not addr.address.startswith("169.254."):
                ip = addr.address
                netmask = addr.netmask or "255.255.255.0"
                try:
                    network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
                    cidr = str(network)
                except Exception:
                    cidr = f"{ip}/24"

                interfaces.append({
                    "name": iface_name,
                    "ip": ip,
                    "netmask": netmask,
                    "cidr": cidr
                })

    return interfaces


def arp_ping_single(ip_str: str) -> Optional[Dict[str, Any]]:
    """
    Pings a single IP using Windows SendARP API.
    Returns host info dict if online, None otherwise.
    """
    mac_addr = (ctypes.c_byte * 6)()
    mac_len = ctypes.c_ulong(6)
    target = inet_addr(ip_str.encode("ascii"))

    t0 = time.time()
    res = SendARP(target, 0, ctypes.byref(mac_addr), ctypes.byref(mac_len))
    latency_ms = round((time.time() - t0) * 1000, 2)

    if res == 0:
        mac = ":".join(f"{b & 0xff:02x}" for b in mac_addr)
        vendor = get_vendor(mac)
        return {
            "ip": ip_str,
            "mac": mac,
            "vendor": vendor,
            "latency_ms": latency_ms,
            "status": "Online",
            "method": "ARP"
        }
    return None


def tcp_ping_single(ip_str: str, port: int = 80, timeout: float = 0.3) -> Optional[Dict[str, Any]]:
    """
    Fallback TCP ping for non-local or routed addresses.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.time()
    try:
        if s.connect_ex((ip_str, port)) == 0:
            latency_ms = round((time.time() - t0) * 1000, 2)
            return {
                "ip": ip_str,
                "mac": "Non disponible (Routé)",
                "vendor": "Inconnu",
                "latency_ms": latency_ms,
                "status": "Online",
                "method": "TCP"
            }
    except Exception:
        pass
    finally:
        s.close()
    return None


def resolve_hostname(ip_str: str) -> str:
    """Resolves DNS reverse lookup for an IP."""
    try:
        host, _, _ = socket.gethostbyaddr(ip_str)
        return host
    except Exception:
        return ""


def netbios_lookup(ip_str: str, timeout: float = 0.5) -> Optional[str]:
    """NetBIOS Name Service query (UDP 137) to get Windows computer names."""
    query = (
        b"\x13\x37\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        b"\x00\x21\x00\x01"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (ip_str, 137))
        data, _ = sock.recvfrom(1024)
        if len(data) > 56:
            num_names = data[56]
            offset = 57
            for _ in range(num_names):
                name = data[offset:offset+15].decode("latin1", errors="ignore").strip()
                name_type = data[offset+15]
                # Type 0x00 is Workstation / Computer name
                if name_type == 0x00 and name and not name.startswith("IS~"):
                    return name
                offset += 18
    except Exception:
        pass
    finally:
        sock.close()
    return None


def ssdp_discover(timeout: float = 2.0) -> Dict[str, Dict[str, str]]:
    """
    Broadcasts SSDP / UPnP M-SEARCH to detect devices like Smart TVs, Routers, Media Servers.
    Returns dict mapping IP -> {'server': str, 'name': str, 'model': str, 'manufacturer': str}
    """
    results = {}
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 2\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(0.5)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)

    try:
        sock.sendto(msg.encode("utf-8"), ("239.255.255.250", 1900))
    except Exception:
        sock.close()
        return results

    start_time = time.time()
    locations_to_fetch = {}

    while time.time() - start_time < timeout:
        try:
            data, addr = sock.recvfrom(4096)
            ip = addr[0]
            text = data.decode("utf-8", errors="ignore")
            server_match = re.search(r"SERVER:\s*(.*)", text, re.I)
            location_match = re.search(r"LOCATION:\s*(.*)", text, re.I)

            server_val = server_match.group(1).strip() if server_match else ""
            location_val = location_match.group(1).strip() if location_match else ""

            if ip not in results:
                results[ip] = {
                    "ssdp_server": server_val,
                    "ssdp_name": "",
                    "ssdp_model": "",
                    "ssdp_manufacturer": ""
                }
                if location_val:
                    locations_to_fetch[ip] = location_val
        except socket.timeout:
            continue
        except Exception:
            break

    sock.close()

    # Quickly parse UPnP XML device descriptions for friendly names
    def fetch_desc(ip_url_tuple):
        dev_ip, url = ip_url_tuple
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ScanAll/1.0"})
            with urllib.request.urlopen(req, timeout=1.0) as resp:
                xml_text = resp.read(8192).decode("utf-8", errors="ignore")
                fname = re.search(r"<friendlyName>(.*?)</friendlyName>", xml_text, re.I)
                mname = re.search(r"<modelName>(.*?)</modelName>", xml_text, re.I)
                manu = re.search(r"<manufacturer>(.*?)</manufacturer>", xml_text, re.I)
                return dev_ip, {
                    "ssdp_name": fname.group(1).strip() if fname else "",
                    "ssdp_model": mname.group(1).strip() if mname else "",
                    "ssdp_manufacturer": manu.group(1).strip() if manu else ""
                }
        except Exception:
            return dev_ip, {}

    with ThreadPoolExecutor(max_workers=10) as ex:
        for dev_ip, info in ex.map(fetch_desc, locations_to_fetch.items()):
            if info:
                results[dev_ip].update({k: v for k, v in info.items() if v})

    return results


def discover_hosts(cidr: str, progress_callback=None) -> List[Dict[str, Any]]:
    """
    Scans a CIDR (e.g. '192.168.1.0/24') and discovers all live hosts.
    Enriches with MAC, Vendor, Hostname, NetBIOS and SSDP info in parallel.
    """
    try:
        network = ipaddress.IPv4Network(cidr, strict=False)
        hosts = [str(ip) for ip in network.hosts()]
    except Exception:
        hosts = [cidr]

    total_hosts = len(hosts)
    discovered = []
    completed = 0

    # 1. Start SSDP discovery in parallel background thread
    bg_ex = ThreadPoolExecutor(max_workers=1)
    ssdp_future = bg_ex.submit(ssdp_discover, 1.5)

    # 2. Parallel host enrichment pool (resolves hostnames & NetBIOS as soon as an IP is detected)
    enrich_pool = ThreadPoolExecutor(max_workers=30)
    enrich_futures = {}

    def do_enrich(host_dict):
        ip = host_dict["ip"]
        host_dict["hostname"] = resolve_hostname(ip)
        nb_name = netbios_lookup(ip)
        host_dict["netbios_name"] = nb_name or ""
        return host_dict

    # 3. Fast ARP sweep
    with ThreadPoolExecutor(max_workers=THREAD_POOL_DISCOVERY) as ex:
        future_to_ip = {ex.submit(arp_ping_single, ip): ip for ip in hosts}
        for future in as_completed(future_to_ip):
            completed += 1
            result = future.result()
            if result:
                discovered.append(result)
                # Immediately launch enrichment concurrently while other IPs are still being probed
                enrich_futures[result["ip"]] = enrich_pool.submit(do_enrich, result)
            if progress_callback:
                progress_callback(completed, total_hosts, f"Découverte ARP: {completed}/{total_hosts} IPs ({len(discovered)} appareils trouvés)...")

    # Retrieve SSDP results
    ssdp_data = {}
    try:
        ssdp_data = ssdp_future.result(timeout=1.5)
    except Exception:
        pass
    bg_ex.shutdown(wait=False)

    # Collect enriched results
    enriched_results = []
    for host in discovered:
        ip = host["ip"]
        if ip in enrich_futures:
            try:
                enriched_host = enrich_futures[ip].result(timeout=1.2)
            except Exception:
                enriched_host = host
        else:
            enriched_host = host

        # Merge SSDP
        if ip in ssdp_data:
            s_info = ssdp_data[ip]
            enriched_host["ssdp_name"] = s_info.get("ssdp_name", "")
            enriched_host["ssdp_model"] = s_info.get("ssdp_model", "")
            enriched_host["ssdp_server"] = s_info.get("ssdp_server", "")
            enriched_host["ssdp_manufacturer"] = s_info.get("ssdp_manufacturer", "")

            if (enriched_host["vendor"] in ("Inconnu", "Fabricant inconnu") or "Aléatoire" in enriched_host["vendor"]) and s_info.get("ssdp_manufacturer"):
                enriched_host["vendor"] = s_info["ssdp_manufacturer"]

        enriched_results.append(enriched_host)

    enrich_pool.shutdown(wait=False)

    # Sort discovered hosts by IP
    enriched_results.sort(key=lambda x: [int(p) for p in x["ip"].split(".")])
    return enriched_results
