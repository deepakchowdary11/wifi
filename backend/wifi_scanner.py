"""WiFi scanning utilities using netsh command on Windows.

This module provides real-time scanning of nearby WiFi networks using the netsh wlan command.
"""

import subprocess
import re
import time
from typing import List, Dict


def _run_netsh_command() -> str:
    """Run the netsh wlan show networks mode=bssid command and return output."""
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            capture_output=True,
            text=True,
            timeout=10
        )
        if result.returncode == 0:
            return result.stdout
        else:
            print(f"Error running netsh: {result.stderr}")
            return ""
    except Exception as e:
        print(f"Failed to run netsh command: {e}")
        return ""


def _parse_netsh_output(output: str) -> List[Dict]:
    """Parse the netsh output and extract network information."""
    networks = []
    lines = output.splitlines()
    current_ssid = None
    current_auth = None

    for i, line in enumerate(lines):
        line = line.strip()
        if line.startswith("SSID"):
            # SSID 1 : NetworkName
            match = re.match(r"SSID \d+ : (.+)", line)
            if match:
                current_ssid = match.group(1).strip()
        elif line.startswith("Authentication"):
            # Authentication          : WPA2-Personal
            match = re.match(r"Authentication\s+:\s+(.+)", line)
            if match:
                auth = match.group(1).strip()
                if auth == "Open":
                    current_auth = "Open"
                elif "WPA3" in auth:
                    current_auth = "WPA3"
                elif "WPA2" in auth:
                    current_auth = "WPA2"
                elif "WPA" in auth:
                    current_auth = "WPA"
                else:
                    current_auth = "Unknown"
        elif line.startswith("BSSID"):
            # BSSID 1                 : 00:11:22:33:44:55
            match = re.match(r"BSSID \d+\s+:\s+([0-9A-Fa-f:]+)", line)
            if match and current_ssid:
                bssid = match.group(1).strip()
                # Now collect the details for this BSSID
                network = {
                    "ssid": current_ssid,
                    "bssid": bssid,
                    "signal": None,
                    "security": current_auth or "Unknown",
                    "channel": None,
                    "radio_type": None,
                    "frequency": None
                }
                # The next lines are indented
                idx = i + 1
                while idx < len(lines) and lines[idx].startswith("    "):
                    subline = lines[idx].strip()
                    if subline.startswith("Signal"):
                        match_sig = re.match(r"Signal\s+:\s+(\d+)%", subline)
                        if match_sig:
                            percent = int(match_sig.group(1))
                            network["signal_percent"] = percent
                            # Convert % to approximate dBm
                            dBm = percent * 0.7 - 100
                            network["signal"] = dBm
                    elif subline.startswith("Radio type"):
                        match_radio = re.match(r"Radio type\s+:\s+(.+)", subline)
                        if match_radio:
                            network["radio_type"] = match_radio.group(1).strip()
                    elif subline.startswith("Channel"):
                        match_chan = re.match(r"Channel\s+:\s+(\d+)", subline)
                        if match_chan:
                            network["channel"] = int(match_chan.group(1))
                    idx += 1
                # Calculate frequency
                ch = network.get("channel")
                if isinstance(ch, int):
                    if ch <= 14:
                        network["frequency"] = 2412 + (ch - 1) * 5
                    else:
                        network["frequency"] = 5000 + ch * 5
                networks.append(network)
    return networks


def scan_networks() -> List[Dict]:
    """Scan nearby WiFi networks and return a list of dicts with network info."""
    output = _run_netsh_command()
    if not output:
        return []
    return _parse_netsh_output(output)


def display_networks(networks: List[Dict]) -> None:
    """Display the networks in a clean table format."""
    if not networks:
        print("No networks found.")
        return

    print(f"{'SSID':<20} {'BSSID':<18} {'Signal':<8} {'Security':<10} {'Channel':<8}")
    print("-" * 70)
    for net in networks:
        ssid = net.get("ssid", "")[:19]
        bssid = net.get("bssid", "")
        signal = f"{net.get('signal', 0):.1f}" if net.get("signal") else "N/A"
        security = net.get("security", "")[:9]
        channel = str(net.get("channel", ""))[:7]
        print(f"{ssid:<20} {bssid:<18} {signal:<8} {security:<10} {channel:<8}")


def real_time_scan(interval: int = 5) -> None:
    """Continuously scan and display networks every 'interval' seconds."""
    try:
        while True:
            print("\n" + "="*50)
            print(f"Scanning WiFi networks at {time.strftime('%H:%M:%S')}")
            networks = scan_networks()
            display_networks(networks)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nReal-time scanning stopped.")


if __name__ == "__main__":
    # For testing
    real_time_scan()
