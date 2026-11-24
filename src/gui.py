"""
Minimalist responsive CustomTkinter GUI for ScanAll.
Provides a 3-mode interface (Découverte, Modéré, Avancé) that adapts smoothly
from half-screen / compact windows up to full-screen displays.
"""

import os
import sys
import time
import threading
import webbrowser
import subprocess
from datetime import datetime
from typing import Optional, List, Dict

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


# Apple-inspired dark monochrome palette + subtle system accents
PALETTE = {
    "bg": "#1C1C1E",
    "card": "#2C2C2E",
    "card_inner": "#232326",
    "recessed": "#141416",
    "border": "#3A3A3C",
    "text": "#F5F5F7",
    "text_muted": "#98989D",
    "accent": "#0A84FF",
    "accent_hover": "#3399FF",
    "secondary_btn": "#3A3A3C",
    "secondary_hover": "#48484A",
    "danger": "#FF453A",
    "danger_hover": "#FF6961",
    "success": "#30D158",
    "warning": "#FF9F0A",
}

MODE_LABEL_TO_KEY = {
    "Découverte": "decouverte",
    "Modéré": "modere",
    "Avancé": "avance",
}

MODE_KEY_TO_LABEL = {v: k for k, v in MODE_LABEL_TO_KEY.items()}

MODE_DESCRIPTIONS = {
    "decouverte": "Inventaire rapide des appareils sans scan de ports.",
    "modere": "Ports courants, services et versions applicatives.",
    "avance": "Plage de ports, timeout et concurrence personnalisés.",
}


class ScanAllGUI:
    def __init__(self):
        if ctk is None:
            raise RuntimeError("customtkinter n'est pas installé. Lancez avec --cli.")

        ctk.set_appearance_mode("Dark")
        ctk.set_default_color_theme("blue")

        self.root = ctk.CTk()
        self.root.title("ScanAll · Inventaire réseau")
        self.root.geometry("760x660")
        self.root.minsize(420, 480)
        self.root.configure(fg_color=PALETTE["bg"])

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
        self._timer_after_id = None

        # Layout responsiveness state
        self._layout_mode = None
        self._resize_after_id = None
        self._init_layout_after_id = None

        # Network interfaces detected
        self.detected_ifaces = []
        self._iface_label_to_cidr: Dict[str, str] = {}

        self._build_ui()
        self._load_interfaces()
        self.root.bind("<Configure>", self._on_window_configure)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._init_layout_after_id = self.root.after(20, lambda: self._apply_responsive_layout(self._get_logical_width()))

    def _build_ui(self):
        self.root.grid_columnconfigure(0, weight=1)
        self.root.grid_rowconfigure(1, weight=1)

        # -------------------------------------------------------------
        # 1. MINIMAL HEADER
        # -------------------------------------------------------------
        header_frame = ctk.CTkFrame(self.root, fg_color="transparent", height=28)
        header_frame.grid(row=0, column=0, padx=14, pady=(10, 4), sticky="ew")
        header_frame.grid_columnconfigure(0, weight=1)

        title_label = ctk.CTkLabel(
            header_frame,
            text="ScanAll",
            height=24,
            font=ctk.CTkFont(size=19, weight="bold"),
            text_color=PALETTE["text"],
        )
        title_label.grid(row=0, column=0, sticky="w")

        self.lbl_target_pill = ctk.CTkLabel(
            header_frame,
            text="● En attente",
            height=24,
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color=PALETTE["success"],
            fg_color=PALETTE["card"],
            corner_radius=12,
            padx=10,
            pady=2,
        )
        self.lbl_target_pill.grid(row=0, column=1, sticky="e")

        # -------------------------------------------------------------
        # SCROLLABLE BODY (Fills full window when tall, scrolls when small)
        # -------------------------------------------------------------
        self.scroll_body = ctk.CTkScrollableFrame(
            self.root,
            fg_color="transparent",
            scrollbar_fg_color=PALETTE["bg"],
            scrollbar_button_color=PALETTE["secondary_btn"],
            scrollbar_button_hover_color=PALETTE["secondary_hover"],
        )
        self.scroll_body.grid(row=1, column=0, padx=8, pady=0, sticky="nsew")
        self.scroll_body.grid_columnconfigure(0, weight=1)
        self.scroll_body.grid_rowconfigure(2, weight=1)
        self.scroll_body._parent_canvas.bind("<Configure>", self._sync_scroll_body_height, add="+")

        # -------------------------------------------------------------
        # 2. CONFIGURATION CARD (NETWORK, MODE, ADVANCED, LAUNCH)
        # -------------------------------------------------------------
        self.config_card = ctk.CTkFrame(
            self.scroll_body,
            corner_radius=12,
            fg_color=PALETTE["card"],
            border_width=1,
            border_color=PALETTE["border"],
        )
        self.config_card.grid(row=0, column=0, padx=6, pady=(2, 4), sticky="ew")
        self.config_card.grid_columnconfigure(0, weight=1)

        # Section: Réseau
        lbl_net = ctk.CTkLabel(
            self.config_card,
            text="Réseau",
            height=18,
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=PALETTE["text_muted"],
        )
        lbl_net.grid(row=0, column=0, padx=12, pady=(8, 3), sticky="w")

        self.net_container = ctk.CTkFrame(self.config_card, fg_color="transparent")
        self.net_container.grid(row=1, column=0, padx=12, pady=(0, 6), sticky="ew")

        self.cidr_var = ctk.StringVar(value="")
        self.cidr_var.trace_add("write", self._on_cidr_changed)

        self.iface_group = ctk.CTkFrame(self.net_container, fg_color="transparent")
        self.iface_group.grid_columnconfigure(0, weight=1)

        self.iface_menu = ctk.CTkOptionMenu(
            self.iface_group,
            values=["Détection..."],
            command=self._on_iface_menu_selected,
            width=120,
            height=28,
            corner_radius=8,
            fg_color=PALETTE["card_inner"],
            button_color=PALETTE["secondary_btn"],
            button_hover_color=PALETTE["secondary_hover"],
            text_color=PALETTE["text"],
            font=ctk.CTkFont(size=12),
        )
        self.iface_menu.grid(row=0, column=0, sticky="ew")

        self.btn_refresh_iface = ctk.CTkButton(
            self.iface_group,
            text="↻",
            width=30,
            height=28,
            corner_radius=8,
            fg_color=PALETTE["secondary_btn"],
            hover_color=PALETTE["secondary_hover"],
            text_color=PALETTE["text"],
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._load_interfaces,
        )
        self.btn_refresh_iface.grid(row=0, column=1, padx=(6, 0))

        self.custom_net_entry = ctk.CTkEntry(
            self.net_container,
            textvariable=self.cidr_var,
            placeholder_text="Adresse IP ou plage CIDR",
            width=120,
            height=28,
            corner_radius=8,
            fg_color=PALETTE["recessed"],
            border_color=PALETTE["border"],
            text_color=PALETTE["text"],
            font=ctk.CTkFont(family="Consolas", size=12),
        )

        # Hairline divider
        sep = ctk.CTkFrame(self.config_card, height=1, fg_color=PALETTE["border"])
        sep.grid(row=2, column=0, padx=12, pady=2, sticky="ew")

        # Section: Mode (Segmented Control)
        lbl_mode = ctk.CTkLabel(
            self.config_card,
            text="Mode",
            height=18,
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=PALETTE["text_muted"],
        )
        lbl_mode.grid(row=3, column=0, padx=12, pady=(4, 2), sticky="w")

        self.category_var = ctk.StringVar(value="modere")
        self.mode_segment = ctk.CTkSegmentedButton(
            self.config_card,
            values=list(MODE_LABEL_TO_KEY.keys()),
            command=self._on_segment_selected,
            height=28,
            corner_radius=8,
            fg_color=PALETTE["recessed"],
            selected_color=PALETTE["accent"],
            selected_hover_color=PALETTE["accent_hover"],
            unselected_color=PALETTE["recessed"],
            unselected_hover_color=PALETTE["card_inner"],
            text_color=PALETTE["text"],
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self.mode_segment.set("Modéré")
        self.mode_segment.grid(row=4, column=0, padx=12, pady=(0, 3), sticky="ew")

        self.lbl_mode_desc = ctk.CTkLabel(
            self.config_card,
            text=MODE_DESCRIPTIONS["modere"],
            height=16,
            font=ctk.CTkFont(size=11),
            text_color=PALETTE["text_muted"],
            anchor="w",
            justify="left",
        )
        self.lbl_mode_desc.grid(row=5, column=0, padx=12, pady=(0, 4), sticky="ew")

        # Collapsible Advanced Panel
        self.advanced_panel = ctk.CTkFrame(
            self.config_card,
            fg_color=PALETTE["card_inner"],
            corner_radius=8,
            border_width=1,
            border_color=PALETTE["border"],
        )
        self._build_advanced_panel()

        # Action Row
        self.action_row = ctk.CTkFrame(self.config_card, fg_color="transparent")
        self.action_row.grid(row=7, column=0, padx=12, pady=(2, 10), sticky="ew")
        self.action_row.grid_columnconfigure(0, weight=1)

        self.auto_open_var = ctk.BooleanVar(value=True)
        self.chk_open = ctk.CTkSwitch(
            self.action_row,
            text="Consulter le rapport",
            variable=self.auto_open_var,
            font=ctk.CTkFont(size=12),
            text_color=PALETTE["text"],
            progress_color=PALETTE["accent"],
            button_color=PALETTE["text"],
        )
        self.chk_open.grid(row=0, column=0, sticky="w", pady=2)

        self.btn_scan = ctk.CTkButton(
            self.action_row,
            text="Démarrer l’inventaire",
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=PALETTE["accent"],
            hover_color=PALETTE["accent_hover"],
            text_color="#FFFFFF",
            corner_radius=8,
            height=32,
            width=136,
            command=self.toggle_scan,
        )
        self.btn_scan.grid(row=0, column=1, sticky="e", padx=(8, 0))

        # -------------------------------------------------------------
        # 3. PROGRESS & METRICS CARD
        # -------------------------------------------------------------
        stats_frame = ctk.CTkFrame(
            self.scroll_body,
            corner_radius=12,
            fg_color=PALETTE["card"],
            border_width=1,
            border_color=PALETTE["border"],
        )
        stats_frame.grid(row=1, column=0, padx=6, pady=4, sticky="ew")
        stats_frame.grid_columnconfigure((0, 1, 2), weight=1)

        self.progress_bar = ctk.CTkProgressBar(
            stats_frame,
            height=6,
            corner_radius=3,
            fg_color=PALETTE["recessed"],
            progress_color=PALETTE["accent"],
        )
        self.progress_bar.set(0)
        self.progress_bar.grid(row=0, column=0, columnspan=3, padx=12, pady=(8, 4), sticky="ew")

        self.lbl_status = ctk.CTkLabel(
            stats_frame,
            text="Prêt",
            height=18,
            font=ctk.CTkFont(size=11),
            text_color=PALETTE["text_muted"],
            anchor="w",
            justify="left",
        )
        self.lbl_status.grid(row=1, column=0, columnspan=3, padx=12, pady=(0, 4), sticky="ew")

        self.lbl_stat_devices = ctk.CTkLabel(
            stats_frame,
            text="Appareils : 0",
            height=20,
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=PALETTE["text"],
        )
        self.lbl_stat_devices.grid(row=2, column=0, padx=12, pady=(0, 8), sticky="w")

        self.lbl_stat_ports = ctk.CTkLabel(
            stats_frame,
            text="Ports : 0",
            height=20,
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=PALETTE["success"],
        )
        self.lbl_stat_ports.grid(row=2, column=1, padx=6, pady=(0, 8), sticky="ew")

        self.lbl_stat_time = ctk.CTkLabel(
            stats_frame,
            text="00.0s",
            height=20,
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            text_color=PALETTE["text_muted"],
        )
        self.lbl_stat_time.grid(row=2, column=2, padx=12, pady=(0, 8), sticky="e")

        # -------------------------------------------------------------
        # 4. ACTIVITY LOG CARD
        # -------------------------------------------------------------
        self.log_frame = ctk.CTkFrame(
            self.scroll_body,
            corner_radius=12,
            fg_color=PALETTE["card"],
            border_width=1,
            border_color=PALETTE["border"],
        )
        self.log_frame.grid(row=2, column=0, padx=6, pady=(4, 2), sticky="nsew")
        self.log_frame.grid_columnconfigure(0, weight=1)
        self.log_frame.grid_rowconfigure(1, weight=1)

        log_title = ctk.CTkLabel(
            self.log_frame,
            text="Journal d’activité",
            height=18,
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=PALETTE["text_muted"],
        )
        log_title.grid(row=0, column=0, padx=12, pady=(6, 2), sticky="w")

        self.log_textbox = ctk.CTkTextbox(
            self.log_frame,
            height=110,
            corner_radius=8,
            font=ctk.CTkFont(family="Consolas", size=11),
            fg_color=PALETTE["recessed"],
            text_color="#D1D1D6",
        )
        self.log_textbox.grid(row=1, column=0, padx=10, pady=(0, 8), sticky="nsew")

        # -------------------------------------------------------------
        # 5. BOTTOM ACTION BAR
        # -------------------------------------------------------------
        self.bottom_bar = ctk.CTkFrame(self.root, fg_color="transparent")
        self.bottom_bar.grid(row=2, column=0, padx=14, pady=(4, 10), sticky="ew")

        self.btn_open_folder = ctk.CTkButton(
            self.bottom_bar,
            text="Dossier",
            height=30,
            width=90,
            corner_radius=8,
            font=ctk.CTkFont(size=12),
            fg_color=PALETTE["secondary_btn"],
            hover_color=PALETTE["secondary_hover"],
            text_color=PALETTE["text"],
            command=self.open_reports_folder,
        )

        self.btn_open_json = ctk.CTkButton(
            self.bottom_bar,
            text="JSON",
            height=30,
            width=80,
            corner_radius=8,
            font=ctk.CTkFont(size=12),
            fg_color=PALETTE["secondary_btn"],
            hover_color=PALETTE["secondary_hover"],
            text_color=PALETTE["text"],
            state="disabled",
            command=self.open_json_file,
        )

        self.btn_open_report = ctk.CTkButton(
            self.bottom_bar,
            text="Rapport HTML",
            height=30,
            width=130,
            corner_radius=8,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color=PALETTE["secondary_btn"],
            hover_color=PALETTE["accent"],
            text_color=PALETTE["text"],
            state="disabled",
            command=self.open_html_report,
        )

    def _build_advanced_panel(self):
        """Constructs the compact collapsible advanced options panel."""
        self.advanced_panel.grid_columnconfigure(0, weight=1)

        # Row 0: Ports + quick presets
        ports_row = ctk.CTkFrame(self.advanced_panel, fg_color="transparent")
        ports_row.grid(row=0, column=0, padx=10, pady=(6, 3), sticky="ew")
        ports_row.grid_columnconfigure(1, weight=1)

        lbl_ports = ctk.CTkLabel(
            ports_row,
            text="Ports",
            height=18,
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=PALETTE["text_muted"],
            width=40,
            anchor="w",
        )
        lbl_ports.grid(row=0, column=0, padx=(0, 4), sticky="w")

        self.adv_ports_var = ctk.StringVar(value="80,443,8080,9000,3389,22,445")
        self.entry_adv_ports = ctk.CTkEntry(
            ports_row,
            textvariable=self.adv_ports_var,
            placeholder_text="80,443 ou 1-1024",
            width=100,
            height=26,
            corner_radius=6,
            fg_color=PALETTE["recessed"],
            border_color=PALETTE["border"],
            text_color=PALETTE["text"],
            font=ctk.CTkFont(family="Consolas", size=11),
        )
        self.entry_adv_ports.grid(row=0, column=1, sticky="ew")

        btn_ports_1000 = ctk.CTkButton(
            ports_row,
            text="Top 1000",
            width=62,
            height=26,
            corner_radius=6,
            fg_color=PALETTE["secondary_btn"],
            hover_color=PALETTE["secondary_hover"],
            font=ctk.CTkFont(size=11),
            command=lambda: self.adv_ports_var.set("top1000"),
        )
        btn_ports_1000.grid(row=0, column=2, padx=(4, 0))

        btn_ports_all = ctk.CTkButton(
            ports_row,
            text="1-1024",
            width=52,
            height=26,
            corner_radius=6,
            fg_color=PALETTE["secondary_btn"],
            hover_color=PALETTE["secondary_hover"],
            font=ctk.CTkFont(size=11),
            command=lambda: self.adv_ports_var.set("1-1024"),
        )
        btn_ports_all.grid(row=0, column=3, padx=(4, 0))

        # Row 1: Timeout & Threads side by side (fits easily down to 420px)
        tuning_row = ctk.CTkFrame(self.advanced_panel, fg_color="transparent")
        tuning_row.grid(row=1, column=0, padx=10, pady=3, sticky="ew")
        tuning_row.grid_columnconfigure((0, 1), weight=1)

        timeout_box = ctk.CTkFrame(tuning_row, fg_color="transparent")
        timeout_box.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        timeout_box.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            timeout_box,
            text="Timeout",
            height=18,
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=PALETTE["text_muted"],
        ).grid(row=0, column=0, padx=(0, 6), sticky="w")

        self.adv_timeout_var = ctk.StringVar(value="Auto")
        ctk.CTkOptionMenu(
            timeout_box,
            variable=self.adv_timeout_var,
            values=["Auto", "0.8s", "1.5s", "2.5s"],
            width=76,
            height=26,
            corner_radius=6,
            fg_color=PALETTE["recessed"],
            button_color=PALETTE["secondary_btn"],
            button_hover_color=PALETTE["secondary_hover"],
            font=ctk.CTkFont(size=11),
        ).grid(row=0, column=1, sticky="ew")

        threads_box = ctk.CTkFrame(tuning_row, fg_color="transparent")
        threads_box.grid(row=0, column=1, padx=(6, 0), sticky="ew")
        threads_box.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            threads_box,
            text="Threads",
            height=18,
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=PALETTE["text_muted"],
        ).grid(row=0, column=0, padx=(0, 6), sticky="w")

        self.adv_threads_var = ctk.StringVar(value="30 threads")
        ctk.CTkOptionMenu(
            threads_box,
            variable=self.adv_threads_var,
            values=["15 threads", "30 threads", "60 threads"],
            width=84,
            height=26,
            corner_radius=6,
            fg_color=PALETTE["recessed"],
            button_color=PALETTE["secondary_btn"],
            button_hover_color=PALETTE["secondary_hover"],
            font=ctk.CTkFont(size=11),
        ).grid(row=0, column=1, sticky="ew")

        # Row 2: Fingerprinting switch
        self.adv_fingerprint_var = ctk.BooleanVar(value=True)
        chk_fp = ctk.CTkSwitch(
            self.advanced_panel,
            text="Détection des versions",
            variable=self.adv_fingerprint_var,
            font=ctk.CTkFont(size=11),
            text_color=PALETTE["text"],
            progress_color=PALETTE["accent"],
            button_color=PALETTE["text"],
        )
        chk_fp.grid(row=2, column=0, padx=10, pady=(3, 6), sticky="w")

    def _get_logical_width(self) -> int:
        try:
            scale = ctk.ScalingTracker.get_window_scaling(self.root) or 1.0
        except Exception:
            scale = 1.0
        return int(round(self.root.winfo_width() / scale))

    def _sync_scroll_body_height(self, _event=None):
        """Stretches inner scrollable frame to fill available height when window is tall."""
        try:
            canvas = self.scroll_body._parent_canvas
            canvas_h = canvas.winfo_height()
            if canvas_h <= 1:
                return
            self.scroll_body.update_idletasks()
            req_h = self.scroll_body.winfo_reqheight()
            target_h = max(req_h, canvas_h)
            canvas.itemconfigure(self.scroll_body._create_window_id, height=target_h)
            canvas.configure(scrollregion=canvas.bbox("all"))
        except Exception:
            pass

    def _on_window_configure(self, event):
        if event.widget != self.root:
            return
        try:
            scale = ctk.ScalingTracker.get_window_scaling(self.root) or 1.0
        except Exception:
            scale = 1.0
        logical_w = int(round(event.width / scale))
        if self._resize_after_id is not None:
            try:
                self.root.after_cancel(self._resize_after_id)
            except Exception:
                pass
        self._resize_after_id = self.root.after(40, lambda: self._apply_responsive_layout(logical_w))

    def _apply_responsive_layout(self, width: int):
        """Adapts grid rows, wraplength, and button distribution to current logical window width."""
        if width <= 1:
            return
        mode = "compact" if width < 640 else "wide"

        # Update dynamic label wraplengths so text never overflows or forces min width
        inner_wrap = max(220, width - 64)
        self.lbl_mode_desc.configure(wraplength=inner_wrap)
        self.lbl_status.configure(wraplength=inner_wrap)

        if mode == self._layout_mode:
            return
        self._layout_mode = mode

        # Reflow network row (side-by-side when wide, stacked when compact)
        self.iface_group.grid_forget()
        self.custom_net_entry.grid_forget()
        if mode == "compact":
            self.net_container.grid_columnconfigure(0, weight=1)
            self.net_container.grid_columnconfigure(1, weight=0)
            self.iface_group.grid(row=0, column=0, sticky="ew", pady=(0, 5))
            self.custom_net_entry.grid(row=1, column=0, sticky="ew")
        else:
            self.net_container.grid_columnconfigure(0, weight=3)
            self.net_container.grid_columnconfigure(1, weight=2)
            self.iface_group.grid(row=0, column=0, sticky="ew", padx=(0, 8))
            self.custom_net_entry.grid(row=0, column=1, sticky="ew")

        # Reflow bottom bar (3 equal columns when compact, right-aligned when wide)
        for btn in (self.btn_open_folder, self.btn_open_json, self.btn_open_report):
            btn.grid_forget()

        if mode == "compact":
            self.bottom_bar.grid_columnconfigure((0, 1, 2), weight=1)
            self.bottom_bar.grid_columnconfigure(3, weight=0)
            self.btn_open_folder.grid(row=0, column=0, sticky="ew", padx=(0, 4))
            self.btn_open_json.grid(row=0, column=1, sticky="ew", padx=4)
            self.btn_open_report.grid(row=0, column=2, sticky="ew", padx=(4, 0))
        else:
            self.bottom_bar.grid_columnconfigure(0, weight=1)
            self.bottom_bar.grid_columnconfigure((1, 2, 3), weight=0)
            self.btn_open_folder.grid(row=0, column=1, padx=(0, 8))
            self.btn_open_json.grid(row=0, column=2, padx=(0, 8))
            self.btn_open_report.grid(row=0, column=3)

        self.root.after_idle(self._sync_scroll_body_height)

    def _on_segment_selected(self, label: str):
        key = MODE_LABEL_TO_KEY.get(label, "modere")
        self.category_var.set(key)
        self._on_category_changed()

    def _on_category_changed(self):
        """Displays or collapses the advanced panel based on mode selection."""
        cat = self.category_var.get()
        self.lbl_mode_desc.configure(text=MODE_DESCRIPTIONS.get(cat, ""))
        if cat == "avance":
            self.advanced_panel.grid(row=6, column=0, padx=14, pady=(2, 6), sticky="ew")
        else:
            self.advanced_panel.grid_forget()
        self.root.after_idle(self._sync_scroll_body_height)

    def _on_cidr_changed(self, *_args):
        cidr = self.cidr_var.get().strip()
        if cidr:
            self.lbl_target_pill.configure(text=f"● {cidr}", text_color=PALETTE["success"])
        else:
            self.lbl_target_pill.configure(text="● Cible requise", text_color=PALETTE["warning"])

    def _load_interfaces(self):
        """Detects all available local network interfaces and populates the menu."""
        try:
            ifaces = get_local_interfaces()
            self.detected_ifaces = ifaces
            self._iface_label_to_cidr.clear()

            if ifaces:
                menu_values = []
                for iface in ifaces:
                    label = f"{iface['name']} · {iface['cidr']}"
                    self._iface_label_to_cidr[label] = iface["cidr"]
                    menu_values.append(label)

                menu_values.append("Personnalisé...")
                self.iface_menu.configure(values=menu_values)
                self.iface_menu.set(menu_values[0])
                self.cidr_var.set(ifaces[0]["cidr"])
            else:
                default_label = "Réseau local · 192.168.1.0/24"
                self._iface_label_to_cidr[default_label] = "192.168.1.0/24"
                self.iface_menu.configure(values=[default_label, "Personnalisé..."])
                self.iface_menu.set(default_label)
                self.cidr_var.set("192.168.1.0/24")
        except Exception as e:
            self.log(f"[!] Erreur détection des interfaces: {e}")

    def _on_iface_menu_selected(self, choice: str):
        if "personnalisé" in choice.lower():
            self.custom_net_entry.focus()
            return
        if choice in self._iface_label_to_cidr:
            self.cidr_var.set(self._iface_label_to_cidr[choice])
            return
        for word in choice.split():
            if "/" in word:
                self.cidr_var.set(word.strip("()"))
                return

    def log(self, text: str):
        """Appends log text in a thread-safe manner."""
        def _append():
            if self.root.winfo_exists():
                self.log_textbox.insert("end", text + "\n")
                self.log_textbox.see("end")
        try:
            self.root.after(0, _append)
        except Exception:
            pass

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
            time_str = f"{mins:02d}m {secs:02d}.{tenths}s"
        else:
            time_str = f"{secs:02d}.{tenths}s"

        self.lbl_stat_time.configure(text=time_str)
        self._timer_after_id = self.root.after(100, self._tick_ui_timer)

    def _stop_ui_timer(self):
        self.timer_running = False
        if self._timer_after_id is not None:
            try:
                self.root.after_cancel(self._timer_after_id)
            except Exception:
                pass
            self._timer_after_id = None

    # -------------------------------------------------------------
    # SCAN EXECUTION CONTROLLER
    # -------------------------------------------------------------
    def toggle_scan(self):
        if self.is_scanning:
            self.scanner.cancel()
            self.btn_scan.configure(text="Arrêt...", state="disabled")
            self.lbl_status.configure(text="Interruption en cours...")
            self._stop_ui_timer()
        else:
            cidr = self.cidr_var.get().strip()
            if not cidr:
                self.lbl_status.configure(
                    text="Sélectionnez un réseau ou saisissez une adresse CIDR.",
                    text_color=PALETTE["danger"],
                )
                return

            self.lbl_status.configure(text="Analyse en cours...", text_color=PALETTE["accent"])
            self.is_scanning = True
            self.btn_scan.configure(
                text="Arrêter",
                fg_color=PALETTE["danger"],
                hover_color=PALETTE["danger_hover"],
                text_color="#FFFFFF",
            )
            self.btn_open_report.configure(state="disabled")
            self.btn_open_json.configure(state="disabled")
            self.progress_bar.set(0)
            self.log_textbox.delete("1.0", "end")
            self.lbl_stat_devices.configure(text="Appareils : 0")
            self.lbl_stat_ports.configure(text="Ports : 0")
            self.lbl_stat_time.configure(text="00.0s")

            category = self.category_var.get()
            self._start_ui_timer()

            self.scan_thread = threading.Thread(
                target=self._run_scan_worker,
                args=(cidr, category),
                daemon=True,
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
                if self.root.winfo_exists():
                    self.progress_bar.set(pct)
                    self.lbl_status.configure(text=msg)
            try:
                self.root.after(0, _update)
            except Exception:
                pass

        def log_msg(msg: str):
            self.log(msg)

        custom_ports = None
        custom_timeout = None
        custom_workers = None
        enable_fp = True

        if category == "avance":
            custom_ports = self._parse_advanced_ports()

            to_val = self.adv_timeout_var.get()
            if "0.8" in to_val:
                custom_timeout = 0.8
            elif "1.5" in to_val:
                custom_timeout = 1.5
            elif "2.5" in to_val:
                custom_timeout = 2.5
            else:
                custom_timeout = None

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
                log_callback=log_msg,
            )

            dev_count = scan_data.get("total_devices", 0)
            port_count = scan_data.get("total_open_ports", 0)

            def _update_stats():
                if self.root.winfo_exists():
                    self.lbl_stat_devices.configure(text=f"Appareils : {dev_count}")
                    self.lbl_stat_ports.configure(text=f"Ports : {port_count}")
            try:
                self.root.after(0, _update_stats)
            except Exception:
                pass

            if scan_data.get("status") == "completed":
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

                self.log(f"\n[✓] Rapports générés dans {self.reports_dir}")
                self.log(f"    HTML : {os.path.basename(html_path)}")
                self.log(f"    JSON : {os.path.basename(json_path)}")
                self.log(f"    CSV  : {os.path.basename(csv_path)}")
                self.log(f"    TXT  : {os.path.basename(txt_path)}\n")

                if self.auto_open_var.get():
                    webbrowser.open(f"file:///{os.path.abspath(html_path)}")

        except Exception as e:
            self.log(f"[!] Erreur pendant le scan : {e}")
        finally:
            self._stop_ui_timer()
            self._on_scan_finished()

    def _on_scan_finished(self):
        def _reset_btn():
            if not self.root.winfo_exists():
                return
            self.is_scanning = False
            self.btn_scan.configure(
                text="Lancer le scan",
                fg_color=PALETTE["accent"],
                hover_color=PALETTE["accent_hover"],
                text_color="#FFFFFF",
                state="normal",
            )
            self.lbl_status.configure(text_color=PALETTE["text_muted"])
            if self.last_html_report:
                self.btn_open_report.configure(state="normal", fg_color=PALETTE["accent"])
            if self.last_json_report:
                self.btn_open_json.configure(state="normal")
        try:
            self.root.after(0, _reset_btn)
        except Exception:
            pass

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

    def _on_close(self):
        self._stop_ui_timer()
        for after_id in (self._resize_after_id, self._init_layout_after_id):
            if after_id is not None:
                try:
                    self.root.after_cancel(after_id)
                except Exception:
                    pass
        if self.is_scanning:
            self.scanner.cancel()
        self.root.destroy()

    def run(self):
        self.root.mainloop()


def launch_gui():
    app = ScanAllGUI()
    app.run()
