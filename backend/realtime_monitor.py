"""Real-time monitoring logic for the WiFi Detector.

This module handles periodic scanning and tracks network history to identify 
newly appearing access points.
"""

import time
from typing import List, Dict, Set
from backend.wifi_scanner import scan_networks
from backend.detection_engine import detect_suspicious_networks, compare_to_history
from backend.risk_analyzer import score_networks

class RealTimeMonitor:
    def __init__(self):
        self.previous_scan: List[Dict] = []
        self.is_first_scan: bool = True

    def perform_scan(self) -> List[Dict]:
        """
        Executes a scan, compares it with history to identify new networks,
        and applies risk scoring.
        
        Returns:
            List[Dict]: A list of processed network dictionaries.
        """
        # 1. Use the existing WiFi scanning function
        raw_networks = scan_networks()
        
        # 2. Detect suspicious traits
        detected = detect_suspicious_networks(raw_networks)
        
        # 3. Compare to history to highlight new networks
        # If it's the first scan, we don't mark everything as "new" yet
        if self.is_first_scan:
            processed = detected
            self.is_first_scan = False
        else:
            processed = compare_to_history(detected, self.previous_scan)
        
        # 4. Apply risk scoring
        scored = score_networks(processed)
        
        # Update history for next iteration
        self.previous_scan = scored
        
        return scored

    @staticmethod
    def get_display_columns(networks: List[Dict]) -> List[Dict]:
        """
        Filters and formats networks for the UI table requirements:
        SSID, BSSID, Signal Strength, Security Type, Channel.
        """
        display_data = []
        for net in networks:
            # Highlight new networks with a star emoji
            is_new = any("New network" in r for r in net.get("detection_reasons", []))
            ssid_display = f"⭐ {net.get('ssid')}" if is_new else net.get('ssid')
            
            display_data.append({
                "Status": "NEW" if is_new else "Existing",
                "SSID": ssid_display,
                "BSSID": net.get("bssid"),
                "Signal (dBm)": net.get("signal"),
                "Security Type": net.get("security"),
                "Security Level": net.get("security_level", "Unknown"),
                "Channel": net.get("channel"),
                "Threat Status": net.get("threat_status", "SAFE"),
                "Risk Score": net.get("risk_score", 0),
                "Risk Level": net.get("risk_label", "SAFE")
            })
        return display_data
