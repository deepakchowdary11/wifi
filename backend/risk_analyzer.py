"""Risk scoring engine for WiFi networks."""

from typing import Dict, List

def get_security_level(security: str) -> str:
    """Categorize security level based on encryption type."""
    sec = (security or "").upper()
    if "WPA3" in sec or "WPA2" in sec:
        return "Secure"
    elif "WPA" in sec:
        return "Moderate"
    else:
        return "Unsafe"


def score_network(network: Dict) -> Dict:
    """
    Risk Score Logic:
    1. Open network → +40 points
    2. Duplicate SSID → +30 points
    3. Signal strength > 80% → +10 points
    
    Classification:
    0–30 → SAFE
    31–60 → SUSPICIOUS
    61–100 → DANGEROUS
    """
    score = 0
    reasons = network.get("detection_reasons", []) or []
    
    # 1. Open network
    sec_level = network.get("security_level", "Unsafe")
    if sec_level == "Unsafe":
        score += 40

    # 2. Duplicate SSID (Evil Twin)
    if any("Evil Twin" in r or "Duplicate" in r for r in reasons):
        score += 30

    # 3. Signal strength greater than 80%
    signal_percent = network.get("signal_percent", 0)
    if signal_percent > 80:
        score += 10

    # Cap score at 100
    score = min(score, 100)

    # Classification
    if score >= 61:
        label = "DANGEROUS"
    elif score >= 31:
        label = "SUSPICIOUS"
    else:
        label = "SAFE"

    return {**network, "risk_score": score, "risk_label": label}


def score_networks(networks: List[Dict]) -> List[Dict]:
    return [score_network(n) for n in networks]
