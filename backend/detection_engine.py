"""Detection rules for Evil Twin and suspicious WiFi networks."""

from typing import List, Dict


def detect_suspicious_networks(networks: List[Dict]) -> List[Dict]:
    """
    Evil Twin Detection Logic:
    1. Group all detected networks by their SSID (Name).
    2. Count how many unique BSSIDs (MAC addresses) are associated with each SSID.
    3. If an SSID has more than one BSSID, it indicates a potential "Evil Twin" 
       where a malicious actor is spoofing a legitimate network name.
    """
    
    # Precompute grouping of BSSIDs per SSID
    ssid_to_bssids = {}
    for net in networks:
        ssid = net.get("ssid", "")
        if ssid not in ssid_to_bssids:
            ssid_to_bssids[ssid] = set()
        ssid_to_bssids[ssid].add(net.get("bssid"))

    results = []
    for net in networks:
        reasons = []
        ssid = net.get("ssid", "")
        security = net.get("security", "")
        signal = net.get("signal", 0)
        
        # --- EVIL TWIN DETECTION MODULE ---
        unique_bssids = ssid_to_bssids.get(ssid, set())
        
        if len(unique_bssids) > 1:
            # If multiple MAC addresses share the same name, mark as suspicious
            threat_status = "SUSPICIOUS"
            reasons.append("Evil Twin Symptom: Duplicate SSID with multiple MAC addresses")
        else:
            threat_status = "SAFE"

        # Additional heuristics (Open networks with strong signals)
        if security.lower() == "open" and signal >= -50:
            reasons.append("Security Alert: Unsecured open network with high signal")
            threat_status = "SUSPICIOUS" # Elevation

        results.append({
            **net, 
            "detection_reasons": reasons, 
            "threat_status": threat_status,
            "duplicate_ssid_count": len(unique_bssids)
        })

    return results


def compare_to_history(current: List[Dict], previous: List[Dict]) -> List[Dict]:
    """Flag networks that appear suddenly compared to previous scan."""
    prev_bssids = {n.get("bssid") for n in previous}
    output = []
    for net in current:
        reasons = list(net.get("detection_reasons", []))
        threat = net.get("threat_status", "SAFE")
        
        if net.get("bssid") not in prev_bssids:
            reasons.append("Info: New network appeared in range")
            
        output.append({**net, "detection_reasons": reasons, "threat_status": threat})
    return output
