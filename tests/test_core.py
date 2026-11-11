# -*- coding: utf-8 -*-
"""
Suite de tests unitaires et d'intégration pour ScanAll
"""
import os
import sys
import unittest
from unittest import mock

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import customtkinter as ctk  # noqa: E402
from src.config import PORTS_MODERE, TOP_1000_PORTS  # noqa: E402
from src.gui import ScanAllGUI  # noqa: E402


SAMPLE_IFACES = [
    {"name": "Wi-Fi", "ip": "192.168.1.25", "netmask": "255.255.255.0", "cidr": "192.168.1.0/24"},
    {"name": "Ethernet", "ip": "10.0.0.5", "netmask": "255.255.255.0", "cidr": "10.0.0.0/24"},
]


class TestScanAllCore(unittest.TestCase):
    def test_gui_responsive_half_screen_and_modes(self):
        with mock.patch("src.gui.get_local_interfaces", return_value=SAMPLE_IFACES):
            app = ScanAllGUI()
            try:
                scale = ctk.ScalingTracker.get_window_scaling(app.root) or 1.0

                # Default target auto-populated from first interface
                self.assertEqual(app.cidr_var.get(), "192.168.1.0/24")
                self.assertIn("192.168.1.0/24", app.lbl_target_pill.cget("text"))

                # Narrow / half-screen size with Advanced mode open
                app.root.geometry("420x480+80+80")
                app.mode_segment.set("Avancé")
                app._on_segment_selected("Avancé")
                app.root.update()
                app._apply_responsive_layout(420)
                app.root.update()

                self.assertEqual(app._layout_mode, "compact")
                self.assertEqual(app.category_var.get(), "avance")
                self.assertTrue(app.advanced_panel.winfo_ismapped())

                actual_h = round(app.root.winfo_height() / scale)
                bottom_end = round(
                    (app.bottom_bar.winfo_rooty() - app.root.winfo_rooty() + app.bottom_bar.winfo_height()) / scale
                )
                log_h = round(app.log_textbox.winfo_height() / scale)
                self.assertLessEqual(bottom_end, actual_h)
                self.assertGreaterEqual(log_h, 100)

                # Half-screen desktop size (640px+) switches to wide layout
                app.root.geometry("760x660+80+80")
                app.root.update()
                app._apply_responsive_layout(760)
                app.root.update()
                self.assertEqual(app._layout_mode, "wide")

                # Switching back to Découverte collapses advanced panel
                app.mode_segment.set("Découverte")
                app._on_segment_selected("Découverte")
                app.root.update()
                self.assertEqual(app.category_var.get(), "decouverte")
                self.assertFalse(app.advanced_panel.winfo_ismapped())
            finally:
                app._on_close()

    def test_interface_switch_and_advanced_ports_parsing(self):
        with mock.patch("src.gui.get_local_interfaces", return_value=SAMPLE_IFACES):
            app = ScanAllGUI()
            try:
                app._on_iface_menu_selected("Ethernet · 10.0.0.0/24")
                self.assertEqual(app.cidr_var.get(), "10.0.0.0/24")
                self.assertIn("10.0.0.0/24", app.lbl_target_pill.cget("text"))

                app.adv_ports_var.set("top1000")
                self.assertEqual(app._parse_advanced_ports(), TOP_1000_PORTS)

                app.adv_ports_var.set("22, 80-82, 443")
                self.assertEqual(app._parse_advanced_ports(), [22, 80, 81, 82, 443])

                app.adv_ports_var.set("")
                self.assertEqual(app._parse_advanced_ports(), PORTS_MODERE)
            finally:
                app._on_close()


if __name__ == "__main__":
    unittest.main()
