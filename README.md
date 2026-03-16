# AI-Based Fake WiFi Access Point Detector (Evil Twin Attack Detection System)

A professional cybersecurity application that scans nearby WiFi networks, detects fake or malicious access points (Evil Twin attacks), assigns risk scores, and alerts users about potentially dangerous networks.

## Features

- WiFi scanning (SSID, BSSID, signal, security, channel, frequency)
- Evil twin detection (duplicate SSIDs, open networks with strong signal, sudden appearances, signal anomalies)
- Risk scoring engine (Safe / Suspicious / Dangerous)
- Real-time dashboard (Streamlit)
- Logging to SQLite and CSV
- Report generation (CSV + PDF)
- Optional ML classifier (scikit-learn)

## Getting Started

### Prerequisites

- Python 3.9+ (Windows recommended)

### Install dependencies

```bash
python -m pip install -r requirements.txt
```

### Run the Dashboard

```bash
streamlit run dashboard/dashboard.py
```

### Notes

- On Windows, `pywifi` requires a supported wireless adapter and may require running with elevated privileges.
- If a real WiFi scan is not possible, the system falls back to simulated scan data for demo purposes.
