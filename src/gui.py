"""
Modern CustomTkinter GUI for ScanAll.
Provides a simplified 3-category interface:
1. Découverte Basique (Instant device inventory without port scan)
2. Scan Modéré (Balanced scan of top services, apps, and versions)
3. Mode Avancé (Customizable ports, timeout, speed, and specific target details)

Features:
- Mandatory network selection step before scanning
- Smooth, high-precision real-time timer (100ms clock loop, no stutter)
- Live stat counters and log feed
- Direct one-click report opening
"""

import os
import sys
import time
import threading
import webbrowser
import subprocess
from datetime import datetime
from typing import Optional, List

try:
    import customtkinter as ctk
except ImportError:
    ctk = None

from src.discovery import get_local_interfaces
from src.scanner import NetworkScanner
from src.config import TOP_1000_PORTS, PORTS_MODERE
from src.reporter import (
    generate_html_report,
    generate_json_report,
    generate_csv_report,
    generate_txt_summary
)


class ScanAllGUI:
    def __init__(self):
        if ctk is None:
            raise RuntimeError("customtkinter n'est pas installé. Lancez avec --cli.")

        ctk.set_appearance_mode("Dark")
        ctk.set_default_color_theme("blue")

        self.root = ctk.CTk()
        self.root.title("ScanAll - Scanner Réseau & Audit de Logiciels")
        self.root.geometry("1020x820")
        self.root.minsize(880, 700)

        self.scanner = NetworkScanner()
        self.scan_thread: Optional[threading.Thread] = None
        self.is_scanning = False
        self.last_html_report = None
        self.last_json_report = None
        self.reports_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "reports"))
        os.makedirs(self.reports_dir, exist_ok=True)

        # Real-time smooth timer state
        self.timer_running = False
        self.scan_start_time = 0.0

        # Network interfaces detected
        self.detected_ifaces = []

        self._build_ui()
        self._load_interfaces()

    def _build_ui(self):
        self.root.grid_columnconfigure(0, weight=1)
        self.root.grid_rowconfigure(3, weight=1)

        # -------------------------------------------------------------
        # 1. HEADER
        # -------------------------------------------------------------
        header_frame = ctk.CTkFrame(self.root, corner_radius=12, fg_color="#101728", border_width=1, border_color="#1e2c47")
        header_frame.grid(row=0, column=0, padx=18, pady=(15, 8), sticky="ew")
        header_frame.grid_columnconfigure(0, weight=1)

        title_label = ctk.CTkLabel(
            header_frame,
            text="🔍 SCANALL - AUDIT RÉSEAU & LOGICIELS",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color="#00e5ff"
        )
        title_label.grid(row=0, column=0, padx=20, pady=(12, 2), sticky="w")

        subtitle_label = ctk.CTkLabel(
            header_frame,
            text="Découvrez tous les appareils, identifiez les ports ouverts et détectez les applications et versions.",
            font=ctk.CTkFont(size=12),
            text_color="#8b9bb4"
        )
        subtitle_label.grid(row=1, column=0, padx=20, pady=(0, 12), sticky="w")

        # -------------------------------------------------------------
        # 2. MAIN CONFIGURATION (NETWORK & 3 CATEGORIES)
        # -------------------------------------------------------------
        main_config_frame = ctk.CTkFrame(self.root, corner_radius=12, fg_color="#131b2e", border_width=1, border_color="#233354")
        main_config_frame.grid(row=1, column=0, padx=18, pady=6, sticky="ew")
        main_config_frame.grid_columnconfigure(1, weight=1)

        # SECTION 1: NETWORK SELECTION
        lbl_step1 = ctk.CTkLabel(
            main_config_frame,
            text="🌐 1. Choisissez le Réseau à Analyser :",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#64b5f6"
        )
        lbl_step1.grid(row=0, column=0, columnspan=3, padx=18, pady=(12, 6), sticky="w")

        net_row_frame = ctk.CTkFrame(main_config_frame, fg_color="transparent")
        net_row_frame.grid(row=1, column=0, columnspan=3, padx=18, pady=(0, 12), sticky="ew")
        net_row_frame.grid_columnconfigure(1, weight=1)

        self.net_choice_var = ctk.StringVar(value="auto")
        self.cidr_var = ctk.StringVar(value="")

        self.iface_menu = ctk.CTkOptionMenu(
            net_row_frame,
            values=["Recherche des cartes réseau..."],
            command=self._on_iface_menu_selected,
            width=360,
            font=ctk.CTkFont(size=13)
        )
        self.iface_menu.grid(row=0, column=0, padx=(0, 10), pady=4, sticky="w")

        self.btn_refresh_iface = ctk.CTkButton(
            net_row_frame,
            text="🔄 Actualiser",
            width=90,
            command=self._load_interfaces
        )
        self.btn_refresh_iface.grid(row=0, column=1, padx=(0, 10), pady=4, sticky="w")

        # Custom network input
        self.custom_net_entry = ctk.CTkEntry(
            net_row_frame,
            textvariable=self.cidr_var,
            placeholder_text="Ou entrez une IP/CIDR (ex: 192.168.1.0/24)",
            width=260,
            font=ctk.CTkFont(size=13)
        )
        self.custom_net_entry.grid(row=0, column=2, padx=(0, 10), pady=4, sticky="w")

        self.lbl_selected_net_badge = ctk.CTkLabel(
            net_row_frame,
            text="🟢 Cible : En attente...",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#00e676"
        )
        self.lbl_selected_net_badge.grid(row=0, column=3, padx=5, pady=4, sticky="e")

        # Separator line
        sep1 = ctk.CTkFrame(main_config_frame, height=1, fg_color="#1e2c47")
        sep1.grid(row=2, column=0, columnspan=3, padx=18, pady=4, sticky="ew")

        # SECTION 2: 3 CATEGORIES SELECTOR
        lbl_step2 = ctk.CTkLabel(
            main_config_frame,
            text="⚡ 2. Sélectionnez la Catégorie de Scan :",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#64b5f6"
        )
        lbl_step2.grid(row=3, column=0, columnspan=3, padx=18, pady=(10, 8), sticky="w")

        cat_frame = ctk.CTkFrame(main_config_frame, fg_color="transparent")
        cat_frame.grid(row=4, column=0, columnspan=3, padx=18, pady=(0, 12), sticky="ew")
        cat_frame.grid_columnconfigure((0, 1, 2), weight=1)

        self.category_var = ctk.StringVar(value="modere")

        # Category 1: Découverte Basique
        self.card_decouverte = ctk.CTkRadioButton(
            cat_frame,
            text="📱 Découverte Basique\n(1 clic, liste tous les appareils en 2s)",
            variable=self.category_var,
            value="decouverte",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_category_changed
        )
        self.card_decouverte.grid(row=0, column=0, padx=8, pady=6, sticky="w")

        # Category 2: Scan Modéré
        self.card_modere = ctk.CTkRadioButton(
            cat_frame,
            text="⚖️ Scan Modéré\n(Ports courants, logiciels & versions)",
            variable=self.category_var,
            value="modere",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_category_changed
        )
        self.card_modere.grid(row=0, column=1, padx=8, pady=6, sticky="w")

        # Category 3: Mode Avancé
        self.card_avance = ctk.CTkRadioButton(
            cat_frame,
            text="🔬 Mode Avancé\n(Plage de ports, vitesse & options)",
            variable=self.category_var,
            value="avance",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_category_changed
        )
        self.card_avance.grid(row=0, column=2, padx=8, pady=6, sticky="w")

        # SECTION 3: ADVANCED DETAILS PANEL (Collapsible)
        self.advanced_panel = ctk.CTkFrame(main_config_frame, fg_color="#0e1525", corner_radius=10, border_width=1, border_color="#233354")
        # Hidden by default, displayed when 'avance' is selected
        self._build_advanced_panel()

        # ACTION ROW: Auto-open checkbox + Big Launch Button
        bottom_config_frame = ctk.CTkFrame(main_config_frame, fg_color="transparent")
        bottom_config_frame.grid(row=6, column=0, columnspan=3, padx=18, pady=(8, 14), sticky="ew")
        bottom_config_frame.grid_columnconfigure(0, weight=1)

        self.auto_open_var = ctk.BooleanVar(value=True)
        chk_open = ctk.CTkCheckBox(
            bottom_config_frame,
            text="Ouvrir automatiquement le rapport HTML dans le navigateur à la fin",
            variable=self.auto_open_var,
            font=ctk.CTkFont(size=12)
        )
        chk_open.pack(side="left", padx=(0, 10))

        self.btn_scan = ctk.CTkButton(
            bottom_config_frame,
            text="🚀 LANCER LE SCAN",
            font=ctk.CTkFont(size=15, weight="bold"),
            fg_color="#00c853",
            hover_color="#00e676",
            text_color="#000",
            height=42,
            width=220,
            command=self.toggle_scan
        )
        self.btn_scan.pack(side="right")

        # -------------------------------------------------------------
        # 3. LIVE STATS & SMOOTH CLOCK BAR
        # -------------------------------------------------------------
        stats_frame = ctk.CTkFrame(self.root, corner_radius=12, fg_color="#131b2e", border_width=1, border_color="#233354")
        stats_frame.grid(row=2, column=0, padx=18, pady=6, sticky="ew")
        stats_frame.grid_columnconfigure((0, 1, 2), weight=1)

        self.progress_bar = ctk.CTkProgressBar(stats_frame, height=12)
        self.progress_bar.set(0)
        self.progress_bar.grid(row=0, column=0, columnspan=3, padx=18, pady=(12, 6), sticky="ew")

        self.lbl_status = ctk.CTkLabel(stats_frame, text="Prêt. Choisissez le réseau et cliquez sur Lancer le Scan.", font=ctk.CTkFont(size=13), text_color="#00e5ff")
        self.lbl_status.grid(row=1, column=0, columnspan=3, padx=18, pady=(0, 8), sticky="w")

        self.lbl_stat_devices = ctk.CTkLabel(stats_frame, text="📱 Appareils détectés : 0", font=ctk.CTkFont(size=13, weight="bold"))
        self.lbl_stat_devices.grid(row=2, column=0, padx=18, pady=(0, 12), sticky="w")

        self.lbl_stat_ports = ctk.CTkLabel(stats_frame, text="⚡ Ports ouverts : 0", font=ctk.CTkFont(size=13, weight="bold"), text_color="#69f0ae")
        self.lbl_stat_ports.grid(row=2, column=1, padx=18, pady=(0, 12), sticky="w")

        # Live Real-Time Clock
        self.lbl_stat_time = ctk.CTkLabel(stats_frame, text="⏱️ Temps écoulé : 00.0s", font=ctk.CTkFont(size=13, weight="bold"), text_color="#82b1ff")
        self.lbl_stat_time.grid(row=2, column=2, padx=18, pady=(0, 12), sticky="e")

        # -------------------------------------------------------------
        # 4. LIVE LOG CONSOLE
        # -------------------------------------------------------------
        log_frame = ctk.CTkFrame(self.root, corner_radius=12, fg_color="#131b2e", border_width=1, border_color="#233354")
        log_frame.grid(row=3, column=0, padx=18, pady=6, sticky="nsew")
        log_frame.grid_columnconfigure(0, weight=1)
        log_frame.grid_rowconfigure(1, weight=1)

        log_title = ctk.CTkLabel(log_frame, text="Journal d'activité en direct :", font=ctk.CTkFont(size=12, weight="bold"))
        log_title.grid(row=0, column=0, padx=15, pady=(8, 2), sticky="w")

        self.log_textbox = ctk.CTkTextbox(
            log_frame,
            font=ctk.CTkFont(family="Consolas", size=12),
            fg_color="#090d16",
            text_color="#a5b4fc"
        )
        self.log_textbox.grid(row=1, column=0, padx=15, pady=(0, 12), sticky="nsew")

        # -------------------------------------------------------------
        # 5. BOTTOM ACTION BAR
        # -------------------------------------------------------------
        action_frame = ctk.CTkFrame(self.root, fg_color="transparent")
        action_frame.grid(row=4, column=0, padx=18, pady=(4, 15), sticky="ew")

        self.btn_open_report = ctk.CTkButton(
            action_frame,
            text="🌐 Ouvrir le Rapport HTML",
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color="#1c2b4a",
            hover_color="#2979ff",
            state="disabled",
            command=self.open_html_report
        )
        self.btn_open_report.pack(side="right", padx=(10, 0))

        self.btn_open_json = ctk.CTkButton(
            action_frame,
            text="💾 Fichier JSON",
            font=ctk.CTkFont(size=13),
            fg_color="#1c2b4a",
            hover_color="#37474f",
            state="disabled",
            command=self.open_json_file
        )
        self.btn_open_json.pack(side="right", padx=(10, 0))

        self.btn_open_folder = ctk.CTkButton(
            action_frame,
            text="📁 Dossier des Rapports",
            font=ctk.CTkFont(size=13),
            fg_color="#1c2b4a",
            hover_color="#37474f",
            command=self.open_reports_folder
        )
        self.btn_open_folder.pack(side="right", padx=(10, 0))

    def _build_advanced_panel(self):
        """Constructs the collapsible advanced details panel."""
        self.advanced_panel.grid_columnconfigure((0, 1, 2, 3), weight=1)

        lbl_adv_title = ctk.CTkLabel(
            self.advanced_panel,
            text="⚙️ Détails avancés de numérisation :",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#00e5ff"
        )
        lbl_adv_title.grid(row=0, column=0, columnspan=4, padx=14, pady=(10, 8), sticky="w")

        # 1. Ports specification
        lbl_ports = ctk.CTkLabel(self.advanced_panel, text="Ports à tester :", font=ctk.CTkFont(size=12, weight="bold"))
        lbl_ports.grid(row=1, column=0, padx=(14, 6), pady=4, sticky="w")

        self.adv_ports_var = ctk.StringVar(value="80,443,8080,9000,3389,22,445")
        self.entry_adv_ports = ctk.CTkEntry(
            self.advanced_panel,
            textvariable=self.adv_ports_var,
            placeholder_text="ex: 80,443,8080 ou 1-1024",
            width=240
        )
        self.entry_adv_ports.grid(row=1, column=1, padx=6, pady=4, sticky="w")

        # Quick port buttons
        btn_ports_1000 = ctk.CTkButton(
            self.advanced_panel,
            text="Top 1000",
            width=80,
            command=lambda: self.adv_ports_var.set("top1000")
        )
        btn_ports_1000.grid(row=1, column=2, padx=4, pady=4, sticky="w")

        btn_ports_all = ctk.CTkButton(
            self.advanced_panel,
            text="1-1024",
            width=70,
            command=lambda: self.adv_ports_var.set("1-1024")
        )
        btn_ports_all.grid(row=1, column=3, padx=(4, 14), pady=4, sticky="w")

        # 2. Timeout and threads
        lbl_timeout = ctk.CTkLabel(self.advanced_panel, text="Timeout par port :", font=ctk.CTkFont(size=12, weight="bold"))
        lbl_timeout.grid(row=2, column=0, padx=(14, 6), pady=6, sticky="w")

        self.adv_timeout_var = ctk.StringVar(value="Auto (Adaptatif)")
        menu_timeout = ctk.CTkOptionMenu(
            self.advanced_panel,
            variable=self.adv_timeout_var,
            values=["Auto (Adaptatif)", "0.8s (Très rapide)", "1.5s (Standard)", "2.5s (Prudent)"],
            width=170
        )
        menu_timeout.grid(row=2, column=1, padx=6, pady=6, sticky="w")

        lbl_threads = ctk.CTkLabel(self.advanced_panel, text="Concurrence (Threads) :", font=ctk.CTkFont(size=12, weight="bold"))
        lbl_threads.grid(row=2, column=2, padx=(10, 6), pady=6, sticky="w")

        self.adv_threads_var = ctk.StringVar(value="30 threads")
        menu_threads = ctk.CTkOptionMenu(
            self.advanced_panel,
            variable=self.adv_threads_var,
            values=["15 threads (Doux)", "30 threads (Standard)", "60 threads (Rapide)"],
            width=170
        )
        menu_threads.grid(row=2, column=3, padx=(4, 14), pady=6, sticky="w")

        # 3. Fingerprinting checkbox
        self.adv_fingerprint_var = ctk.BooleanVar(value=True)
        chk_fp = ctk.CTkCheckBox(
            self.advanced_panel,
            text="Extraction approfondie des versions applicatives (Bannières, Titres web, Certificats SSL)",
            variable=self.adv_fingerprint_var,
            font=ctk.CTkFont(size=12)
        )
        chk_fp.grid(row=3, column=0, columnspan=4, padx=14, pady=(6, 12), sticky="w")

    def _on_category_changed(self):
        """Displays or collapses the advanced panel based on category selection."""
        cat = self.category_var.get()
        if cat == "avance":
            self.advanced_panel.grid(row=5, column=0, columnspan=3, padx=18, pady=(4, 10), sticky="ew")
        else:
            self.advanced_panel.grid_forget()

    def _load_interfaces(self):
        """Detects all available local network interfaces and populates the menu."""
        try:
            ifaces = get_local_interfaces()
            self.detected_ifaces = ifaces

            if ifaces:
                menu_values = []
                for iface in ifaces:
                    menu_values.append(f"{iface['name']} - {iface['ip']} (Sous-réseau : {iface['cidr']})")

                menu_values.append("✏️ Réseau personnalisé...")
                self.iface_menu.configure(values=menu_values)
                self.iface_menu.set(menu_values[0])
                self.cidr_var.set(ifaces[0]["cidr"])
                self.lbl_selected_net_badge.configure(text=f"🟢 Cible : {ifaces[0]['cidr']}")
            else:
                self.iface_menu.configure(values=["192.168.1.0/24 (Sous-réseau local standard)"])
                self.cidr_var.set("192.168.1.0/24")
                self.lbl_selected_net_badge.configure(text="🟢 Cible : 192.168.1.0/24")
        except Exception as e:
            self.log(f"[!] Erreur détection des interfaces: {e}")

    def _on_iface_menu_selected(self, choice: str):
        if "personnalisé" in choice.lower():
            self.custom_net_entry.focus()
            self.lbl_selected_net_badge.configure(text="🟡 Entrez l'IP ou CIDR ci-contre")
        else:
            for iface in self.detected_ifaces:
                if iface["cidr"] in choice:
                    self.cidr_var.set(iface["cidr"])
                    self.lbl_selected_net_badge.configure(text=f"🟢 Cible : {iface['cidr']}")
                    return
            # Fallback
            words = choice.split()
            for w in words:
                if "/" in w:
                    self.cidr_var.set(w.strip("()"))
                    self.lbl_selected_net_badge.configure(text=f"🟢 Cible : {w.strip('()')}")
                    return

    def log(self, text: str):
        """Appends log text in a thread-safe manner."""
        def _append():
            self.log_textbox.insert("end", text + "\n")
            self.log_textbox.see("end")
        self.root.after(0, _append)

    # -------------------------------------------------------------
    # SMOOTH REAL-TIME TIMER ENGINE
    # -------------------------------------------------------------
    def _start_ui_timer(self):
        """Starts the smooth 100ms clock loop on the main Tkinter thread."""
        self.scan_start_time = time.time()
        self.timer_running = True
        self._tick_ui_timer()

    def _tick_ui_timer(self):
        """Smoothly updates the elapsed time label 10 times per second without lag."""
        if not self.timer_running:
            return

        elapsed = time.time() - self.scan_start_time
        mins = int(elapsed // 60)
        secs = int(elapsed % 60)
        tenths = int((elapsed * 10) % 10)

        if mins > 0:
            time_str = f"⏱️ Temps écoulé : {mins:02d}m {secs:02d}.{tenths}s"
        else:
            time_str = f"⏱️ Temps écoulé : {secs:02d}.{tenths}s"

        self.lbl_stat_time.configure(text=time_str)
        # Re-schedule next tick in 100ms
        self.root.after(100, self._tick_ui_timer)

    def _stop_ui_timer(self):
        self.timer_running = False

    # -------------------------------------------------------------
    # SCAN EXECUTION CONTROLLER
    # -------------------------------------------------------------
    def toggle_scan(self):
        if self.is_scanning:
            # Cancel scan
            self.scanner.cancel()
            self.btn_scan.configure(text="Arrêt en cours...", state="disabled")
            self.lbl_status.configure(text="Arrêt demandé par l'utilisateur...")
            self._stop_ui_timer()
        else:
            # Validate network selection
            cidr = self.cidr_var.get().strip()
            if not cidr:
                self.lbl_status.configure(
                    text="⚠️ Veuillez choisir un réseau ou entrer une adresse valide avant de démarrer.",
                    text_color="#ff5252"
                )
                return

            self.lbl_status.configure(text_color="#00e5ff")
            self.is_scanning = True
            self.btn_scan.configure(
                text="⏹️ ARRÊTER LE SCAN",
                fg_color="#d50000",
                hover_color="#ff1744",
                text_color="#fff"
            )
            self.btn_open_report.configure(state="disabled")
            self.btn_open_json.configure(state="disabled")
            self.progress_bar.set(0)
            self.log_textbox.delete("1.0", "end")
            self.lbl_stat_devices.configure(text="📱 Appareils détectés : 0")
            self.lbl_stat_ports.configure(text="⚡ Ports ouverts : 0")

            category = self.category_var.get()

            # Start smooth timer
            self._start_ui_timer()

            # Launch scan in background thread
            self.scan_thread = threading.Thread(
                target=self._run_scan_worker,
                args=(cidr, category),
                daemon=True
            )
            self.scan_thread.start()

    def _parse_advanced_ports(self) -> Optional[List[int]]:
        """Parses ports specified in the advanced panel."""
        raw = self.adv_ports_var.get().strip().lower()
        if not raw:
            return PORTS_MODERE
        if raw == "top1000":
            return TOP_1000_PORTS

        ports = set()
        for token in raw.split(","):
            token = token.strip()
            if not token:
                continue
            if "-" in token:
                try:
                    start_p, end_p = token.split("-", 1)
                    s_int = max(1, min(65535, int(start_p)))
                    e_int = max(1, min(65535, int(end_p)))
                    if s_int <= e_int and (e_int - s_int) <= 5000:
                        ports.update(range(s_int, e_int + 1))
                except Exception:
                    pass
            else:
                try:
                    p = int(token)
                    if 1 <= p <= 65535:
                        ports.add(p)
                except Exception:
                    pass

        return sorted(list(ports)) if ports else PORTS_MODERE

    def _run_scan_worker(self, cidr: str, category: str):
        def update_progress(pct: float, msg: str):
            def _update():
                self.progress_bar.set(pct)
                self.lbl_status.configure(text=msg)
            self.root.after(0, _update)

        def log_msg(msg: str):
            self.log(msg)

        custom_ports = None
        custom_timeout = None
        custom_workers = None
        enable_fp = True

        if category == "avance":
            custom_ports = self._parse_advanced_ports()

            # Parse timeout
            to_val = self.adv_timeout_var.get()
            if "0.8" in to_val:
                custom_timeout = 0.8
            elif "1.5" in to_val:
                custom_timeout = 1.5
            elif "2.5" in to_val:
                custom_timeout = 2.5
            else:
                custom_timeout = None

            # Parse threads
            thr_val = self.adv_threads_var.get()
            if "15" in thr_val:
                custom_workers = 15
            elif "60" in thr_val:
                custom_workers = 60
            else:
                custom_workers = 30

            enable_fp = self.adv_fingerprint_var.get()

        try:
            scan_data = self.scanner.run_scan(
                cidr=cidr,
                preset=category,
                custom_ports=custom_ports,
                custom_timeout=custom_timeout,
                custom_workers=custom_workers,
                enable_fingerprinting=enable_fp,
                progress_callback=update_progress,
                log_callback=log_msg
            )

            dev_count = scan_data.get("total_devices", 0)
            port_count = scan_data.get("total_open_ports", 0)

            def _update_stats():
                self.lbl_stat_devices.configure(text=f"📱 Appareils détectés : {dev_count}")
                self.lbl_stat_ports.configure(text=f"⚡ Ports ouverts : {port_count}")
            self.root.after(0, _update_stats)

            if scan_data.get("status") == "completed":
                # Generate reports
                ts_str = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
                base_name = f"Rapport_Scan_{ts_str}"

                html_path = os.path.join(self.reports_dir, f"{base_name}.html")
                json_path = os.path.join(self.reports_dir, f"{base_name}.json")
                csv_path = os.path.join(self.reports_dir, f"{base_name}.csv")
                txt_path = os.path.join(self.reports_dir, f"{base_name}.txt")

                generate_html_report(scan_data, html_path)
                generate_json_report(scan_data, json_path)
                generate_csv_report(scan_data, csv_path)
                generate_txt_summary(scan_data, txt_path)

                self.last_html_report = html_path
                self.last_json_report = json_path

                self.log(f"\n[✓] Tous les rapports ont été générés avec succès :")
                self.log(f"    - 📄 Rapport Web HTML : {html_path}")
                self.log(f"    - 💾 Fichier JSON      : {json_path}")
                self.log(f"    - 📊 Tableur CSV       : {csv_path}")
                self.log(f"    - 📝 Synthèse Texte    : {txt_path}\n")

                if self.auto_open_var.get():
                    webbrowser.open(f"file:///{os.path.abspath(html_path)}")

        except Exception as e:
            self.log(f"[!] Erreur critique pendant le scan: {e}")
        finally:
            self._stop_ui_timer()
            self._on_scan_finished()

    def _on_scan_finished(self):
        def _reset_btn():
            self.is_scanning = False
            self.btn_scan.configure(
                text="🚀 LANCER LE SCAN",
                fg_color="#00c853",
                hover_color="#00e676",
                text_color="#000",
                state="normal"
            )
            if self.last_html_report:
                self.btn_open_report.configure(state="normal")
            if self.last_json_report:
                self.btn_open_json.configure(state="normal")
        self.root.after(0, _reset_btn)

    def open_html_report(self):
        if self.last_html_report and os.path.exists(self.last_html_report):
            webbrowser.open(f"file:///{os.path.abspath(self.last_html_report)}")

    def open_json_file(self):
        if self.last_json_report and os.path.exists(self.last_json_report):
            if sys.platform == "win32":
                os.startfile(self.last_json_report)
            else:
                subprocess.Popen(["xdg-open", self.last_json_report])

    def open_reports_folder(self):
        if os.path.exists(self.reports_dir):
            if sys.platform == "win32":
                os.startfile(self.reports_dir)
            else:
                subprocess.Popen(["xdg-open", self.reports_dir])

    def run(self):
        self.root.mainloop()


def launch_gui():
    app = ScanAllGUI()
    app.run()
