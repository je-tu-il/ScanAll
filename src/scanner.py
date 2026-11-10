"""
Core scanning orchestrator for ScanAll.
Coordinates host discovery, port scanning, banner grabbing, and device classification.
"""

import time
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Callable, Optional

from src.config import (
    PORTS_DECOUVERTE,
    PORTS_MODERE,
    PORTS_RAPIDE,
    PORTS_STANDARD,
    TOP_1000_PORTS,
    THREAD_POOL_SCAN,
    SOCKET_CONNECT_TIMEOUT
)
from src.discovery import discover_hosts, get_local_interfaces
from src.banner_grabber import fingerprint_service


def classify_device(host: Dict[str, Any], open_ports: List[Dict[str, Any]]) -> str:
    """
    Infers device category based on vendor, open ports, banners, and hostnames.
    Categories:
    - 🌐 Routeur / Box Internet
    - 💻 Ordinateur Windows
    - 🐧 Serveur Linux
    - 🍏 Appareil Apple (iPhone/Mac)
    - 📺 Smart TV / Multimédia
    - 🖨️ Imprimante Réseau
    - 💾 Serveur NAS / Stockage
    - 📱 Smartphone / Tablette
    - 💡 Objet Connecté (IoT)
    - 🔌 Équipement Réseau
    """
    vendor = (host.get("vendor") or "").lower()
    hostname = (host.get("hostname") or "").lower()
    netbios = (host.get("netbios_name") or "").lower()
    ssdp_name = (host.get("ssdp_name") or "").lower()
    ip = host.get("ip", "")
    port_nums = [p["port"] for p in open_ports]
    banners = " ".join([p.get("app_name", "") + " " + p.get("title", "") for p in open_ports]).lower()

    # Routeur / Box
    if "freebox" in vendor or "sagemcom" in vendor or "arcadyan" in vendor or "fritz!box" in vendor or "box fai" in vendor:
        return "🌐 Routeur / Box Internet"
    if ip.endswith(".1") or ip.endswith(".254"):
        if 53 in port_nums or 80 in port_nums or "freebox" in banners or "openwrt" in banners:
            return "🌐 Routeur / Box Internet"

    # Smart TV & Media
    if "lg innotek" in vendor or "lg electronics" in vendor or "webos" in banners:
        return "📺 Smart TV / Écran Connecté (LG)"
    if "samsung" in vendor and (8000 in port_nums or "tizen" in banners or "tv" in ssdp_name):
        return "📺 Smart TV (Samsung)"
    if "roku" in vendor or "chromecast" in banners or "nest" in vendor:
        return "📺 Passerelle Multimédia / Streaming"
    if "playstation" in vendor or "sony" in vendor:
        return "🎮 Console de Jeux / Média"
    if "sonos" in vendor:
        return "🔊 Enceinte Connectée (Sonos)"

    # Imprimante
    if any(p in port_nums for p in (515, 631, 9100)):
        return "🖨️ Imprimante Réseau"
    if any(m in vendor for m in ("brother", "canon", "epson", "xerox", "lexmark", "kyocera", "hewlett packard")):
        return "🖨️ Imprimante / Périphérique HP"

    # NAS
    if "synology" in vendor or "qnap" in vendor or "truenas" in banners or 5000 in port_nums and "dsm" in banners:
        return "💾 Serveur NAS / Stockage"

    # Apple (iPhone, iPad, Mac)
    if "apple" in vendor:
        if "iphone" in hostname or "iphone" in ssdp_name:
            return "📱 Apple iPhone"
        if "ipad" in hostname:
            return "📱 Apple iPad"
        if "mac" in hostname or "macbook" in hostname:
            return "💻 Apple Mac"
        return "🍏 Équipement Apple"

    # IoT / ESP32
    if "espressif" in vendor or "tuya" in vendor or "shelly" in vendor or "hue" in vendor:
        return "💡 Objet Connecté (IoT / Domotique)"

    # Windows PC
    if (135 in port_nums and 445 in port_nums) or netbios or "desktop-" in hostname or "windows" in banners:
        return "💻 Ordinateur Windows"

    # Linux Server
    if 22 in port_nums or "linux" in banners or "ubuntu" in banners or "debian" in banners:
        return "🐧 Serveur Linux / Unix"

    # Mobile with randomized MAC
    if "aléatoire" in vendor or "privée" in vendor:
        return "📱 Smartphone / Appareil Mobile (MAC Privée)"

    if open_ports:
        return "🖥️ Hôte Réseau Actif"

    return "🔌 Appareil Connecté"


def calculate_timeout(latency_ms: float) -> float:
    """Calculates adaptive socket timeout based on host round-trip latency."""
    if latency_ms <= 0:
        return 1.2
    lat_s = latency_ms / 1000.0
    return max(1.2, min(3.8, (lat_s * 2.2) + 0.6))


def scan_single_port(ip: str, port: int, timeout: float = 1.2, retries: int = 1) -> Optional[int]:
    """Tests if a single TCP port is open, with a retry to overcome firewall rate-limiting."""
    for attempt in range(retries + 1):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((ip, port))
            return port
        except (socket.timeout, OSError):
            if attempt < retries:
                time.sleep(0.15)
        finally:
            try:
                s.close()
            except Exception:
                pass
    return None


def scan_host_ports(ip: str, ports_to_scan: List[int], max_workers: int = 25, timeout: float = 1.2) -> List[int]:
    """Scans all requested ports for a given IP with rate-limiting protection and adaptive timeout."""
    open_ports = []
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(scan_single_port, ip, p, timeout): p for p in ports_to_scan}
        for f in as_completed(futures):
            res = f.result()
            if res is not None:
                open_ports.append(res)
    open_ports.sort()
    return open_ports


class NetworkScanner:
    def __init__(self):
        self.is_cancelled = False

    def cancel(self):
        self.is_cancelled = True

    def run_scan(
        self,
        cidr: str,
        preset: str = "modere",
        custom_ports: Optional[List[int]] = None,
        custom_timeout: Optional[float] = None,
        custom_workers: Optional[int] = None,
        enable_fingerprinting: bool = True,
        progress_callback: Optional[Callable[[float, str], None]] = None,
        log_callback: Optional[Callable[[str], None]] = None
    ) -> Dict[str, Any]:
        """
        Executes a complete scan pipeline:
        1. Auto-discover hosts on CIDR
        2. Port scan on all detected hosts (or skip if 'decouverte')
        3. Deep service & software version fingerprinting
        4. Classification & grouping
        """
        self.is_cancelled = False
        t_start = time.time()

        def log(msg: str):
            if log_callback:
                log_callback(msg)

        def progress(pct: float, status_msg: str):
            if progress_callback:
                progress_callback(pct, status_msg)

        # Select ports based on preset
        preset_clean = preset.lower()
        if preset_clean in ("decouverte", "basique"):
            ports = []
        elif preset_clean in ("modere", "standard", "rapide"):
            ports = PORTS_MODERE
        elif preset_clean in ("avance", "custom") and custom_ports is not None:
            ports = sorted(list(set(custom_ports)))
        elif preset_clean == "profond":
            ports = TOP_1000_PORTS
        elif custom_ports is not None:
            ports = sorted(list(set(custom_ports)))
        else:
            ports = PORTS_MODERE

        workers = custom_workers if custom_workers and custom_workers > 0 else THREAD_POOL_SCAN

        mode_labels = {
            "decouverte": "DÉCOUVERTE BASIQUE (Inventaire Appareils)",
            "basique": "DÉCOUVERTE BASIQUE (Inventaire Appareils)",
            "modere": "SCAN MODÉRÉ (Ports & Logiciels)",
            "standard": "SCAN MODÉRÉ (Ports & Logiciels)",
            "rapide": "SCAN MODÉRÉ (Ports & Logiciels)",
            "avance": "MODE AVANCÉ (Personnalisé)",
            "custom": "MODE AVANCÉ (Personnalisé)",
            "profond": "MODE PROFOND (Top 1000 Ports)"
        }
        mode_label = mode_labels.get(preset_clean, preset.upper())

        log(f"[*] Démarrage du scan sur le réseau : {cidr}")
        log(f"[*] Mode sélectionné : {mode_label}")
        if ports:
            log(f"[*] Ports ciblés par appareil : {len(ports)} ports ({workers} threads)")
        else:
            log("[*] Aucun scan de ports (Inventaire des appareils uniquement)")

        progress(0.05, "Découverte des appareils sur le réseau (ARP/SSDP)...")

        # 1. Discover hosts
        hosts = discover_hosts(cidr, progress_callback=lambda cur, tot, m: progress(0.05 + 0.35 * (cur / max(tot, 1)), m))

        if self.is_cancelled:
            log("[!] Scan interrompu par l'utilisateur.")
            return {"status": "cancelled", "devices": []}

        log(f"[+] Découverte terminée : {len(hosts)} appareils actifs trouvés.")

        # 2. Mode Découverte Basique -> Fin immédiate après inventaire
        if preset_clean in ("decouverte", "basique") or len(ports) == 0:
            results = []
            for host in hosts:
                category = classify_device(host, [])
                device_record = {
                    "ip": host["ip"],
                    "mac": host.get("mac", ""),
                    "vendor": host.get("vendor", "Inconnu"),
                    "hostname": host.get("hostname", ""),
                    "netbios_name": host.get("netbios_name", ""),
                    "ssdp_name": host.get("ssdp_name", ""),
                    "ssdp_model": host.get("ssdp_model", ""),
                    "latency_ms": host.get("latency_ms", 0),
                    "category": category,
                    "open_ports_count": 0,
                    "ports": []
                }
                results.append(device_record)

            duration = round(time.time() - t_start, 2)
            log(f"\n[✓] Découverte basique terminée en {duration}s!")
            log(f"[✓] {len(results)} appareils inventoriés avec succès sur le réseau.")
            progress(1.0, f"Découverte terminée en {duration}s ({len(results)} appareils inventoriés)")

            return {
                "status": "completed",
                "cidr": cidr,
                "preset": "decouverte",
                "preset_label": "Découverte Basique (Inventaire Réseau)",
                "ports_scanned_count": 0,
                "scan_duration_sec": duration,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "total_devices": len(results),
                "total_open_ports": 0,
                "devices": results
            }

        progress(0.40, f"{len(hosts)} appareils trouvés. Analyse des ports et versions...")

        results = []
        total_open_ports = 0
        total_hosts = len(hosts)

        # 3. Port scan & fingerprinting for each host
        for idx, host in enumerate(hosts):
            if self.is_cancelled:
                log("[!] Scan interrompu par l'utilisateur.")
                break

            ip = host["ip"]
            display_name = host.get("hostname") or host.get("ssdp_name") or host.get("netbios_name") or host["vendor"]
            log(f"[*] [{idx+1}/{total_hosts}] Analyse des ports pour {ip} ({display_name})...")

            if custom_timeout and custom_timeout > 0:
                host_timeout = custom_timeout
            else:
                host_timeout = calculate_timeout(host.get("latency_ms", 0))

            open_port_nums = scan_host_ports(ip, ports, max_workers=workers, timeout=host_timeout)

            port_details = []
            if open_port_nums:
                log(f"  [+] {len(open_port_nums)} port(s) ouvert(s) sur {ip}: {open_port_nums}")
                total_open_ports += len(open_port_nums)

                # Fingerprint each open port
                for p in open_port_nums:
                    if enable_fingerprinting:
                        fp = fingerprint_service(ip, p)
                    else:
                        from src.config import COMMON_PORTS
                        fp = {
                            "service": COMMON_PORTS.get(p, f"TCP/{p}"),
                            "app_name": COMMON_PORTS.get(p, f"Port {p}"),
                            "version": "",
                            "title": "",
                            "banner": "",
                            "details": ""
                        }
                    fp["port"] = p
                    port_details.append(fp)
                    app_desc = fp.get("app_name", "")
                    ver_desc = f" v{fp['version']}" if fp.get("version") else ""
                    log(f"      -> Port {p}/TCP: {app_desc}{ver_desc}")
            else:
                log(f"  [-] Aucun port ouvert détecté parmi les ports testés.")

            # Classify device
            category = classify_device(host, port_details)

            device_record = {
                "ip": ip,
                "mac": host.get("mac", ""),
                "vendor": host.get("vendor", "Inconnu"),
                "hostname": host.get("hostname", ""),
                "netbios_name": host.get("netbios_name", ""),
                "ssdp_name": host.get("ssdp_name", ""),
                "ssdp_model": host.get("ssdp_model", ""),
                "latency_ms": host.get("latency_ms", 0),
                "category": category,
                "open_ports_count": len(port_details),
                "ports": port_details
            }
            results.append(device_record)

            progress_val = 0.40 + 0.58 * ((idx + 1) / max(total_hosts, 1))
            progress(progress_val, f"Analyse {idx+1}/{total_hosts}: {ip} ({len(port_details)} ports ouverts)")

        duration = round(time.time() - t_start, 2)
        log(f"\n[✓] Scan complet terminé en {duration}s!")
        log(f"[✓] Synthèse : {len(results)} appareils, {total_open_ports} ports ouverts.")
        progress(1.0, f"Scan terminé en {duration}s ({len(results)} appareils, {total_open_ports} ports ouverts)")

        return {
            "status": "completed",
            "cidr": cidr,
            "preset": preset_clean,
            "preset_label": mode_label,
            "ports_scanned_count": len(ports),
            "scan_duration_sec": duration,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_devices": len(results),
            "total_open_ports": total_open_ports,
            "devices": results
        }
