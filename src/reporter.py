"""
Report generator for ScanAll.
Generates:
1. Interactive standalone HTML dashboard (responsive, filterable, modern CSS)
2. Structured JSON file
3. Tabular CSV file
4. Plaintext summary TXT file
"""

import json
import csv
import os
import time
from typing import Dict, Any


def generate_html_report(scan_data: Dict[str, Any], output_path: str) -> str:
    """Generates a rich, interactive, standalone HTML dashboard."""
    devices = scan_data.get("devices", [])
    total_devices = scan_data.get("total_devices", 0)
    total_ports = scan_data.get("total_open_ports", 0)
    duration = scan_data.get("scan_duration_sec", 0)
    timestamp = scan_data.get("timestamp", time.strftime("%Y-%m-%d %H:%M:%S"))
    cidr = scan_data.get("cidr", "Inconnu")
    preset_label = scan_data.get("preset_label") or scan_data.get("preset", "standard").upper()

    # Count software/apps identified
    apps_identified = sum(
        1 for d in devices for p in d.get("ports", [])
        if p.get("version") or (p.get("app_name") and p.get("app_name") != p.get("service"))
    )

    devices_json = json.dumps(devices, ensure_ascii=False)

    html_content = f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Rapport de Scan Réseau - ScanAll</title>
    <style>
        :root {{
            --bg-primary: #0a0e17;
            --bg-card: #131b2e;
            --bg-card-hover: #19243d;
            --border-color: #233354;
            --text-main: #f0f4fc;
            --text-muted: #8b9bb4;
            --accent-cyan: #00e5ff;
            --accent-blue: #2979ff;
            --accent-green: #00e676;
            --accent-orange: #ff9100;
            --accent-red: #ff1744;
            --accent-purple: #d500f9;
            --font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
        }}

        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}

        body {{
            background: var(--bg-primary);
            color: var(--text-main);
            font-family: var(--font-family);
            line-height: 1.5;
            padding: 24px;
        }}

        .container {{
            max-width: 1400px;
            margin: 0 auto;
        }}

        /* Header */
        header {{
            background: linear-gradient(135deg, #131b2e 0%, #1c2b4a 100%);
            border: 1px solid var(--border-color);
            border-radius: 16px;
            padding: 28px;
            margin-bottom: 24px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.5);
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 20px;
        }}

        .header-title h1 {{
            font-size: 28px;
            font-weight: 800;
            background: linear-gradient(90deg, #00e5ff, #2979ff);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 6px;
            display: flex;
            align-items: center;
            gap: 12px;
        }}

        .header-title p {{
            color: var(--text-muted);
            font-size: 14px;
        }}

        .header-actions {{
            display: flex;
            gap: 12px;
            flex-wrap: wrap;
        }}

        .btn {{
            background: #1c2b4a;
            color: var(--text-main);
            border: 1px solid var(--border-color);
            padding: 10px 18px;
            border-radius: 8px;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.2s ease;
            text-decoration: none;
            display: inline-flex;
            align-items: center;
            gap: 8px;
        }}

        .btn:hover {{
            background: var(--accent-blue);
            color: #fff;
            border-color: var(--accent-blue);
            transform: translateY(-2px);
            box-shadow: 0 4px 12px rgba(41, 121, 255, 0.4);
        }}

        .btn-cyan {{
            background: rgba(0, 229, 255, 0.15);
            border-color: var(--accent-cyan);
            color: var(--accent-cyan);
        }}
        .btn-cyan:hover {{
            background: var(--accent-cyan);
            color: #000;
            border-color: var(--accent-cyan);
            box-shadow: 0 4px 12px rgba(0, 229, 255, 0.4);
        }}

        /* KPI Dashboard Stats */
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }}

        .stat-card {{
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 14px;
            padding: 20px;
            display: flex;
            flex-direction: column;
            gap: 8px;
            position: relative;
            overflow: hidden;
        }}

        .stat-card::before {{
            content: "";
            position: absolute;
            top: 0;
            left: 0;
            width: 4px;
            height: 100%;
            background: var(--accent-cyan);
        }}
        .stat-card.green::before {{ background: var(--accent-green); }}
        .stat-card.blue::before {{ background: var(--accent-blue); }}
        .stat-card.orange::before {{ background: var(--accent-orange); }}

        .stat-label {{
            font-size: 13px;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            color: var(--text-muted);
        }}

        .stat-value {{
            font-size: 32px;
            font-weight: 800;
            color: var(--text-main);
        }}

        .stat-sub {{
            font-size: 12px;
            color: var(--text-muted);
        }}

        /* Filter & Search Bar */
        .search-section {{
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 14px;
            padding: 16px 20px;
            margin-bottom: 24px;
            display: flex;
            gap: 16px;
            align-items: center;
            flex-wrap: wrap;
        }}

        .search-box {{
            flex: 1;
            min-width: 280px;
            position: relative;
        }}

        .search-box input {{
            width: 100%;
            background: #0d1322;
            border: 1px solid var(--border-color);
            border-radius: 10px;
            padding: 12px 16px 12px 42px;
            color: #fff;
            font-size: 15px;
            outline: none;
            transition: border-color 0.2s;
        }}

        .search-box input:focus {{
            border-color: var(--accent-cyan);
            box-shadow: 0 0 10px rgba(0, 229, 255, 0.2);
        }}

        .search-icon {{
            position: absolute;
            left: 14px;
            top: 50%;
            transform: translateY(-50%);
            color: var(--text-muted);
            font-size: 16px;
        }}

        .filter-pills {{
            display: flex;
            gap: 8px;
            flex-wrap: wrap;
        }}

        .pill {{
            background: #0d1322;
            border: 1px solid var(--border-color);
            color: var(--text-muted);
            padding: 8px 14px;
            border-radius: 20px;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.2s;
        }}

        .pill:hover, .pill.active {{
            background: rgba(0, 229, 255, 0.15);
            color: var(--accent-cyan);
            border-color: var(--accent-cyan);
        }}

        /* Device Cards */
        .devices-list {{
            display: flex;
            flex-direction: column;
            gap: 16px;
        }}

        .device-card {{
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 14px;
            overflow: hidden;
            transition: transform 0.15s, border-color 0.15s;
        }}

        .device-card:hover {{
            border-color: #3b507d;
        }}

        .device-header {{
            padding: 18px 22px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            cursor: pointer;
            user-select: none;
            background: rgba(255,255,255,0.01);
            flex-wrap: wrap;
            gap: 14px;
        }}

        .device-main-info {{
            display: flex;
            align-items: center;
            gap: 16px;
            flex-wrap: wrap;
        }}

        .device-icon {{
            font-size: 28px;
            width: 48px;
            height: 48px;
            display: flex;
            align-items: center;
            justify-content: center;
            background: rgba(0, 229, 255, 0.1);
            border-radius: 12px;
            border: 1px solid rgba(0, 229, 255, 0.2);
        }}

        .device-names {{
            display: flex;
            flex-direction: column;
        }}

        .device-ip-row {{
            display: flex;
            align-items: center;
            gap: 10px;
        }}

        .device-ip {{
            font-size: 18px;
            font-weight: 700;
            color: #fff;
            letter-spacing: 0.3px;
        }}

        .device-name-sub {{
            color: var(--text-muted);
            font-size: 13px;
            margin-top: 2px;
        }}

        .device-badges {{
            display: flex;
            gap: 8px;
            align-items: center;
            flex-wrap: wrap;
        }}

        .badge {{
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 700;
            display: inline-flex;
            align-items: center;
            gap: 5px;
        }}

        .badge-vendor {{
            background: rgba(41, 121, 255, 0.15);
            color: #82b1ff;
            border: 1px solid rgba(41, 121, 255, 0.3);
        }}

        .badge-category {{
            background: rgba(213, 0, 249, 0.15);
            color: #ea80fc;
            border: 1px solid rgba(213, 0, 249, 0.3);
        }}

        .badge-ports-count {{
            background: rgba(0, 230, 118, 0.15);
            color: #69f0ae;
            border: 1px solid rgba(0, 230, 118, 0.3);
        }}
        .badge-ports-zero {{
            background: rgba(255, 255, 255, 0.05);
            color: var(--text-muted);
            border: 1px solid var(--border-color);
        }}

        .device-details {{
            border-top: 1px solid var(--border-color);
            background: #0d1322;
            padding: 20px 24px;
        }}

        .meta-strip {{
            display: flex;
            gap: 24px;
            margin-bottom: 18px;
            font-size: 13px;
            color: var(--text-muted);
            flex-wrap: wrap;
            border-bottom: 1px dashed #1e2c47;
            padding-bottom: 12px;
        }}

        .meta-item strong {{
            color: var(--text-main);
        }}

        /* Ports Table */
        .ports-table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 14px;
        }}

        .ports-table th {{
            text-align: left;
            padding: 10px 14px;
            background: #141c2f;
            color: var(--text-muted);
            font-weight: 700;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            border-bottom: 2px solid var(--border-color);
        }}

        .ports-table td {{
            padding: 12px 14px;
            border-bottom: 1px solid #1a253d;
            vertical-align: top;
        }}

        .ports-table tr:hover td {{
            background: rgba(255,255,255,0.02);
        }}

        .port-tag {{
            font-family: monospace;
            font-weight: 700;
            background: rgba(0, 229, 255, 0.1);
            color: var(--accent-cyan);
            padding: 3px 8px;
            border-radius: 6px;
            border: 1px solid rgba(0, 229, 255, 0.3);
            display: inline-block;
        }}

        .app-highlight {{
            font-weight: 700;
            color: #fff;
            display: inline-flex;
            align-items: center;
            gap: 8px;
        }}

        .version-badge {{
            background: rgba(0, 230, 118, 0.2);
            color: #00e676;
            border: 1px solid rgba(0, 230, 118, 0.4);
            padding: 2px 8px;
            border-radius: 12px;
            font-size: 12px;
            font-weight: 700;
        }}

        .detail-line {{
            font-size: 12px;
            color: var(--text-muted);
            margin-top: 4px;
        }}

        .banner-preview {{
            font-family: monospace;
            font-size: 12px;
            background: #080c14;
            padding: 4px 8px;
            border-radius: 4px;
            border: 1px solid #1e2c47;
            color: #90caf9;
            display: inline-block;
            max-width: 450px;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }}

        /* Empty state */
        .empty-ports {{
            color: var(--text-muted);
            font-style: italic;
            padding: 8px 0;
            font-size: 13px;
        }}

        /* Footer */
        footer {{
            margin-top: 40px;
            text-align: center;
            color: var(--text-muted);
            font-size: 13px;
            border-top: 1px solid var(--border-color);
            padding-top: 20px;
        }}

        @media print {{
            body {{ background: #fff; color: #000; padding: 0; }}
            header, .stat-card, .device-card {{ background: #fff; border: 1px solid #ccc; box-shadow: none; }}
            .header-actions, .search-section {{ display: none; }}
            .device-details {{ display: block !important; background: #fff; }}
            .ports-table th {{ background: #f0f0f0; color: #000; }}
            .port-tag, .version-badge {{ border: 1px solid #000; color: #000; background: none; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <header>
            <div class="header-title">
                <h1>🔍 ScanAll - Rapport Réseau & Logiciels</h1>
                <p>Scan du sous-réseau <strong>{cidr}</strong> | Mode <strong>{preset_label}</strong> | Exécuté le <strong>{timestamp}</strong> ({duration}s)</p>
            </div>
            <div class="header-actions">
                <button class="btn btn-cyan" onclick="toggleAllCards()">📂 Tout Déplier / Replier</button>
                <button class="btn" onclick="window.print()">🖨️ Imprimer / PDF</button>
                <button class="btn" onclick="exportJSON()">💾 Exporter JSON</button>
            </div>
        </header>

        <!-- KPI Stats -->
        <div class="stats-grid">
            <div class="stat-card cyan">
                <span class="stat-label">Appareils Détectés</span>
                <span class="stat-value">{total_devices}</span>
                <span class="stat-sub">Actifs sur le réseau {cidr}</span>
            </div>
            <div class="stat-card green">
                <span class="stat-label">Ports Ouverts</span>
                <span class="stat-value">{total_ports}</span>
                <span class="stat-sub">Services réseau accessibles</span>
            </div>
            <div class="stat-card blue">
                <span class="stat-label">Logiciels & Versions</span>
                <span class="stat-value">{apps_identified}</span>
                <span class="stat-sub">Identifiés avec bannières</span>
            </div>
            <div class="stat-card orange">
                <span class="stat-label">Durée Totale</span>
                <span class="stat-value">{duration}s</span>
                <span class="stat-sub">Multi-threadé & ARP direct</span>
            </div>
        </div>

        <!-- Search & Filter Controls -->
        <div class="search-section">
            <div class="search-box">
                <span class="search-icon">🔍</span>
                <input type="text" id="searchInput" placeholder="Rechercher par IP, fabricant, port, logiciel (ex: nginx, 80, Apple, Freebox)..." onkeyup="filterDevices()">
            </div>
            <div class="filter-pills">
                <span class="pill active" onclick="setFilter('all', this)">Tous ({total_devices})</span>
                <span class="pill" onclick="setFilter('has_ports', this)">Avec ports ouverts</span>
                <span class="pill" onclick="setFilter('router', this)">Routeurs / Box</span>
                <span class="pill" onclick="setFilter('windows', this)">Windows</span>
                <span class="pill" onclick="setFilter('apple', this)">Apple</span>
                <span class="pill" onclick="setFilter('media', this)">TV / IoT</span>
            </div>
        </div>

        <!-- Devices List -->
        <div class="devices-list" id="devicesList">
"""

    # Generate device cards
    for idx, d in enumerate(devices):
        ip = d.get("ip", "")
        mac = d.get("mac", "Inconnu")
        vendor = d.get("vendor", "Inconnu")
        category = d.get("category", "🔌 Appareil Connecté")
        hostname = d.get("hostname") or d.get("ssdp_name") or d.get("netbios_name") or ""
        latency = d.get("latency_ms", 0)
        open_ports = d.get("ports", [])
        ports_count = len(open_ports)

        # Device icon
        icon = "🔌"
        if "Routeur" in category:
            icon = "🌐"
        elif "Windows" in category:
            icon = "💻"
        elif "Linux" in category:
            icon = "🐧"
        elif "Apple" in category:
            icon = "🍏"
        elif "TV" in category or "Média" in category or "Streaming" in category:
            icon = "📺"
        elif "Imprimante" in category:
            icon = "🖨️"
        elif "NAS" in category:
            icon = "💾"
        elif "IoT" in category or "Connecté" in category:
            icon = "💡"
        elif "Smartphone" in category:
            icon = "📱"

        ports_badge_class = "badge-ports-count" if ports_count > 0 else "badge-ports-zero"
        ports_badge_text = f"⚡ {ports_count} port(s) ouvert(s)" if ports_count > 0 else "0 port ouvert"

        # Search index string
        ports_search_text = " ".join([f"{p['port']} {p.get('app_name','')} {p.get('version','')} {p.get('service','')} {p.get('title','')}" for p in open_ports])
        search_data = f"{ip} {mac} {vendor} {category} {hostname} {ports_search_text}".lower().replace('"', '')

        html_content += f"""
            <div class="device-card" data-search="{search_data}" data-category="{category}" data-ports="{ports_count}">
                <div class="device-header" onclick="toggleCard('card-{idx}')">
                    <div class="device-main-info">
                        <div class="device-icon">{icon}</div>
                        <div class="device-names">
                            <div class="device-ip-row">
                                <span class="device-ip">{ip}</span>
                            </div>
                            <span class="device-name-sub">{hostname if hostname else 'Nom d\'hôte non résolu'}</span>
                        </div>
                    </div>
                    <div class="device-badges">
                        <span class="badge badge-vendor">{vendor}</span>
                        <span class="badge badge-category">{category}</span>
                        <span class="badge {ports_badge_class}">{ports_badge_text}</span>
                    </div>
                </div>
                <div class="device-details" id="card-{idx}">
                    <div class="meta-strip">
                        <div class="meta-item">Adresse MAC: <strong>{mac}</strong></div>
                        <div class="meta-item">Fabricant: <strong>{vendor}</strong></div>
                        <div class="meta-item">Latence: <strong>{latency} ms</strong></div>
                        <div class="meta-item">Catégorie: <strong>{category}</strong></div>
                    </div>
"""

        if open_ports:
            html_content += """
                    <table class="ports-table">
                        <thead>
                            <tr>
                                <th style="width: 100px;">Port</th>
                                <th style="width: 160px;">Service</th>
                                <th>Logiciel & Version Détectés</th>
                                <th>Détails & Bannières</th>
                            </tr>
                        </thead>
                        <tbody>
"""
            for p in open_ports:
                port_num = p.get("port", "")
                service_name = p.get("service", "TCP")
                app_name = p.get("app_name", service_name)
                version = p.get("version", "")
                title = p.get("title", "")
                banner = p.get("banner", "")
                details = p.get("details", "")

                version_badge = f'<span class="version-badge">v{version}</span>' if version else ''
                title_html = f'<div class="detail-line"><strong>Titre web:</strong> {title}</div>' if title else ''
                details_html = f'<div class="detail-line">{details}</div>' if details else ''
                banner_html = f'<div class="banner-preview" title="{banner}">{banner}</div>' if banner else '<span style="color: #555;">-</span>'

                html_content += f"""
                            <tr>
                                <td><span class="port-tag">{port_num}/TCP</span></td>
                                <td><strong>{service_name}</strong></td>
                                <td>
                                    <div class="app-highlight">
                                        <span>{app_name}</span>
                                        {version_badge}
                                    </div>
                                    {title_html}
                                </td>
                                <td>
                                    {banner_html}
                                    {details_html}
                                </td>
                            </tr>
"""
            html_content += """
                        </tbody>
                    </table>
"""
        else:
            html_content += """
                    <div class="empty-ports">Aucun port ouvert détecté parmi les ports scannés.</div>
"""

        html_content += """
                </div>
            </div>
"""

    html_content += f"""
        </div>

        <footer>
            <p>ScanAll - Généré automatiquement le {timestamp} | Détection native ARP & Fingerprinting applicatif.</p>
        </footer>
    </div>

    <script>
        const rawDevicesData = {devices_json};
        let currentFilter = 'all';

        function toggleCard(cardId) {{
            const card = document.getElementById(cardId);
            if (card) {{
                card.style.display = card.style.display === 'none' ? 'block' : 'none';
            }}
        }}

        function toggleAllCards() {{
            const details = document.querySelectorAll('.device-details');
            if (details.length === 0) return;
            const isAnyHidden = Array.from(details).some(d => d.style.display === 'none');
            details.forEach(d => {{
                d.style.display = isAnyHidden ? 'block' : 'none';
            }});
        }}

        function setFilter(filterType, element) {{
            currentFilter = filterType;
            document.querySelectorAll('.pill').forEach(p => p.classList.remove('active'));
            if (element) element.classList.add('active');
            filterDevices();
        }}

        function filterDevices() {{
            const query = document.getElementById('searchInput').value.toLowerCase().trim();
            const cards = document.querySelectorAll('.device-card');

            cards.forEach(card => {{
                const searchData = card.getAttribute('data-search') || '';
                const category = (card.getAttribute('data-category') || '').toLowerCase();
                const ports = parseInt(card.getAttribute('data-ports') || '0', 10);

                let matchesFilter = true;
                if (currentFilter === 'has_ports') {{
                    matchesFilter = ports > 0;
                }} else if (currentFilter === 'router') {{
                    matchesFilter = category.includes('routeur') || category.includes('box');
                }} else if (currentFilter === 'windows') {{
                    matchesFilter = category.includes('windows');
                }} else if (currentFilter === 'apple') {{
                    matchesFilter = category.includes('apple') || category.includes('iphone') || category.includes('mac');
                }} else if (currentFilter === 'media') {{
                    matchesFilter = category.includes('tv') || category.includes('iot') || category.includes('connecté');
                }}

                const matchesQuery = query === '' || searchData.includes(query);

                if (matchesFilter && matchesQuery) {{
                    card.style.display = 'block';
                }} else {{
                    card.style.display = 'none';
                }}
            }});
        }}

        function exportJSON() {{
            const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(rawDevicesData, null, 2));
            const dlAnchor = document.createElement('a');
            dlAnchor.setAttribute("href", dataStr);
            dlAnchor.setAttribute("download", "scanall_export_" + new Date().toISOString().slice(0,10) + ".json");
            dlAnchor.click();
        }}
    </script>
</body>
</html>
"""

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    return output_path


def generate_json_report(scan_data: Dict[str, Any], output_path: str) -> str:
    """Saves complete structured JSON report."""
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(scan_data, f, indent=2, ensure_ascii=False)
    return output_path


def generate_csv_report(scan_data: Dict[str, Any], output_path: str) -> str:
    """Exports all open ports and devices to a tabular CSV file."""
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    devices = scan_data.get("devices", [])

    fieldnames = [
        "IP", "MAC", "Fabricant", "Nom_Hote", "NetBIOS", "Categorie",
        "Latence_ms", "Port", "Service", "Application", "Version", "Titre_Web", "Banniere"
    ]

    with open(output_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=";")
        writer.writeheader()

        for d in devices:
            ports = d.get("ports", [])
            base_info = {
                "IP": d.get("ip", ""),
                "MAC": d.get("mac", ""),
                "Fabricant": d.get("vendor", ""),
                "Nom_Hote": d.get("hostname", "") or d.get("ssdp_name", ""),
                "NetBIOS": d.get("netbios_name", ""),
                "Categorie": d.get("category", ""),
                "Latence_ms": d.get("latency_ms", 0),
            }

            if ports:
                for p in ports:
                    row = dict(base_info)
                    row.update({
                        "Port": p.get("port", ""),
                        "Service": p.get("service", ""),
                        "Application": p.get("app_name", ""),
                        "Version": p.get("version", ""),
                        "Titre_Web": p.get("title", ""),
                        "Banniere": p.get("banner", "")
                    })
                    writer.writerow(row)
            else:
                row = dict(base_info)
                row.update({
                    "Port": "",
                    "Service": "",
                    "Application": "Aucun port ouvert",
                    "Version": "",
                    "Titre_Web": "",
                    "Banniere": ""
                })
                writer.writerow(row)

    return output_path


def generate_txt_summary(scan_data: Dict[str, Any], output_path: str) -> str:
    """Generates a clean plaintext summary report."""
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    devices = scan_data.get("devices", [])
    total_devices = scan_data.get("total_devices", 0)
    total_ports = scan_data.get("total_open_ports", 0)
    duration = scan_data.get("scan_duration_sec", 0)
    timestamp = scan_data.get("timestamp", time.strftime("%Y-%m-%d %H:%M:%S"))
    cidr = scan_data.get("cidr", "")

    lines = [
        "=" * 80,
        f" RAPPORT DE SCAN RÉSEAU - SCANALL",
        f" Date : {timestamp}  |  Sous-réseau : {cidr}  |  Durée : {duration}s",
        f" Appareils trouvés : {total_devices}  |  Total ports ouverts : {total_ports}",
        "=" * 80,
        ""
    ]

    for d in devices:
        ip = d.get("ip")
        mac = d.get("mac")
        vendor = d.get("vendor")
        cat = d.get("category")
        name = d.get("hostname") or d.get("ssdp_name") or d.get("netbios_name") or "Sans nom"
        ports = d.get("ports", [])

        lines.append(f"[{ip}] - {name} ({cat})")
        lines.append(f"  MAC : {mac}  |  Fabricant : {vendor}  |  Latence : {d.get('latency_ms')}ms")

        if ports:
            lines.append("  Ports ouverts & Logiciels :")
            for p in ports:
                p_num = p.get("port")
                svc = p.get("service")
                app = p.get("app_name")
                ver = f" v{p['version']}" if p.get("version") else ""
                title = f" (Titre: '{p['title']}')" if p.get("title") else ""
                lines.append(f"    - Port {p_num}/TCP : {app}{ver} [{svc}]{title}")
        else:
            lines.append("  Ports ouverts : Aucun détecté")

        lines.append("-" * 80)

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    return output_path
