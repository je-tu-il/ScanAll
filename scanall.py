"""
ScanAll - Scanner Réseau & Détecteur de Logiciels / Versions.
Point d'entrée principal (GUI ou Ligne de commande CLI).
"""

import os
import sys
import argparse
import webbrowser
from datetime import datetime

# Configure Windows console encoding for UTF-8 support
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from src.discovery import get_local_interfaces
from src.scanner import NetworkScanner
from src.reporter import (
    generate_html_report,
    generate_json_report,
    generate_csv_report,
    generate_txt_summary
)


def run_cli_scan(args):
    """Executes ScanAll in terminal/command-line mode."""
    print("=" * 70)
    print("  🔍 SCANALL - SCANNER RÉSEAU & AUDIT DE LOGICIELS / VERSIONS")
    print("=" * 70)

    # 1. Determine target CIDR
    target = args.target
    if not target:
        ifaces = get_local_interfaces()
        if ifaces:
            target = ifaces[0]["cidr"]
            print(f"[*] Interface réseau détectée : {ifaces[0]['name']} ({ifaces[0]['ip']})")
        else:
            target = "192.168.1.0/24"
    print(f"[*] Cible : {target}")
    print(f"[*] Mode  : {args.mode.upper()}")
    print("-" * 70)

    # 2. Setup Scanner
    scanner = NetworkScanner()

    def progress_callback(pct, msg):
        pct_int = int(pct * 100)
        sys.stdout.write(f"\r[{pct_int:3d}%] {msg:<60}")
        sys.stdout.flush()

    def log_callback(msg):
        # Clean terminal output
        sys.stdout.write("\n" + msg)
        sys.stdout.flush()

    # 3. Parse custom ports if any
    custom_ports = None
    if args.ports:
        try:
            custom_ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]
        except ValueError:
            print("[!] Erreur: format de ports invalide. Exemple: --ports 80,443,8080")
            return

    # 4. Run Scan
    scan_data = scanner.run_scan(
        cidr=target,
        preset=args.mode,
        custom_ports=custom_ports,
        progress_callback=progress_callback,
        log_callback=log_callback
    )

    print("\n" + "=" * 70)
    print(f"[✓] Scan terminé avec succès en {scan_data.get('scan_duration_sec')}s !")
    print(f"    - Appareils détectés : {scan_data.get('total_devices')}")
    print(f"    - Ports ouverts      : {scan_data.get('total_open_ports')}")
    print("=" * 70)

    # 5. Generate Reports
    reports_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "reports"))
    os.makedirs(reports_dir, exist_ok=True)

    ts_str = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    base_name = f"Rapport_Scan_{ts_str}"

    html_path = os.path.join(reports_dir, f"{base_name}.html")
    json_path = os.path.join(reports_dir, f"{base_name}.json")
    csv_path = os.path.join(reports_dir, f"{base_name}.csv")
    txt_path = os.path.join(reports_dir, f"{base_name}.txt")

    generate_html_report(scan_data, html_path)
    generate_json_report(scan_data, json_path)
    generate_csv_report(scan_data, csv_path)
    generate_txt_summary(scan_data, txt_path)

    print("\n[+] Fichiers générés dans le dossier 'reports/' :")
    print(f"    📄 Rapport Interactif HTML : {html_path}")
    print(f"    💾 Données brutes JSON     : {json_path}")
    print(f"    📊 Tableur Excel CSV       : {csv_path}")
    print(f"    📝 Synthèse texte TXT      : {txt_path}\n")

    if not args.no_browser:
        webbrowser.open(f"file:///{os.path.abspath(html_path)}")


def main():
    parser = argparse.ArgumentParser(
        description="ScanAll - Scanner réseau complet avec détection des versions d'applications et logiciels."
    )
    parser.add_argument(
        "--cli",
        action="store_true",
        help="Exécute le scan directement dans la console sans ouvrir l'interface graphique."
    )
    parser.add_argument(
        "-t", "--target",
        type=str,
        default=None,
        help="Sous-réseau ou IP cible (ex: 192.168.1.0/24 ou 192.168.1.50). Auto-détecté par défaut."
    )
    parser.add_argument(
        "-m", "--mode",
        choices=["decouverte", "modere", "avance", "rapide", "standard", "profond", "custom"],
        default="modere",
        help="Mode de scan : 'decouverte' (inventaire express 2s), 'modere' (ports & versions), 'avance' (sur-mesure)."
    )
    parser.add_argument(
        "-p", "--ports",
        type=str,
        default=None,
        help="Liste de ports personnalisés séparés par des virgules (ex: 80,443,8080,9000)."
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Ne pas ouvrir automatiquement le rapport HTML dans le navigateur une fois le scan terminé."
    )

    args = parser.parse_args()

    # If --cli or any CLI options provided, run in CLI mode
    # Otherwise launch GUI
    if args.cli or args.target or args.ports:
        run_cli_scan(args)
    else:
        try:
            from src.gui import launch_gui
            launch_gui()
        except Exception as e:
            print(f"[!] Impossible de démarrer l'interface graphique ({e}).")
            print("[*] Bascule automatique en mode CLI (Console)...")
            run_cli_scan(args)


if __name__ == "__main__":
    main()
