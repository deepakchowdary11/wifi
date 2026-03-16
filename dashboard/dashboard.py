"""Streamlit dashboard for the Fake WiFi Access Point Detector."""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(__file__)))

import streamlit as st
import pandas as pd
import plotly.express as px
import datetime
import time

from backend.wifi_scanner import scan_networks
from backend.detection_engine import detect_suspicious_networks, compare_to_history
from backend.risk_analyzer import score_networks
from database.database import log_scan, fetch_recent_scans
from backend.report_generator import export_csv, export_pdf
from backend.realtime_monitor import RealTimeMonitor


SESSION_HISTORY_KEY = "scan_history"
MONITOR_STATE_KEY = "rt_monitor_obj"


def _build_dataframe(networks):
    return pd.DataFrame(networks)


def _render_alerts(networks):
    alerts = [n for n in networks if n.get("risk_label") in ("Suspicious", "Dangerous")]
    if not alerts:
        st.success("No threats detected.")
        return

    for net in alerts:
        label = net.get("risk_label")
        if label == "Dangerous":
            st.error(
                f"⚠ POSSIBLE ATTACK: {net.get('ssid')} ({net.get('bssid')})\n" +
                f"Reasons: {', '.join(net.get('detection_reasons', []))}"
            )
        else:
            st.warning(
                f"⚠ Suspicious: {net.get('ssid')} ({net.get('bssid')})\n" +
                f"Reasons: {', '.join(net.get('detection_reasons', []))}"
            )


def _render_network_table(networks, is_live=False):
    if not networks:
        st.info("No networks found. Try scanning.")
        return

    if is_live:
        # Use filtered columns for Real-Time Monitoring requirement
        display_data = RealTimeMonitor.get_display_columns(networks)
        df = pd.DataFrame(display_data)
        
        # Color styling for "NEW" status
        def color_new(val):
            color = '#00ff00' if val == 'NEW' else 'inherit'
            return f'color: {color}'
        
        st.dataframe(df.style.applymap(color_new, subset=['Status']), use_container_width=True)
    else:
        df = _build_dataframe(networks)
        df_display = df[
            [
                "ssid",
                "bssid",
                "signal",
                "security",
                "channel",
                "risk_score",
                "risk_label",
            ]
        ]
        st.dataframe(df_display, use_container_width=True)


def main():
    st.set_page_config(
        page_title="Fake WiFi Detector",
        layout="wide",
    )

    st.title("🛡️ AI WiFi Security Dashboard")

    # Initialize Real-Time Monitor in session state
    if MONITOR_STATE_KEY not in st.session_state:
        st.session_state[MONITOR_STATE_KEY] = RealTimeMonitor()

    # Sidebar
    st.sidebar.header("Scan Controls")
    scan_button = st.sidebar.button("Quick Scan")
    
    st.sidebar.markdown("---")
    st.sidebar.subheader("Real-Time Monitoring")
    live_toggle = st.sidebar.checkbox("Enable Live Monitoring", help="Scans automatically every 5 seconds")

    if SESSION_HISTORY_KEY not in st.session_state:
        st.session_state[SESSION_HISTORY_KEY] = []

    # Handle Manual Scan
    if scan_button:
        with st.spinner("Scanning..."):
            scored = st.session_state[MONITOR_STATE_KEY].perform_scan()
            st.session_state[SESSION_HISTORY_KEY] = scored
            # Log to DB
            timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
            for net in scored:
                log_scan({"timestamp": timestamp, **net})

    # Main Display Area
    if live_toggle:
        st.info("🔄 Live Monitoring active. Refreshing every 5 seconds...")
        live_placeholder = st.empty()
        
        # Loop for real-time monitoring
        while live_toggle:
            scored = st.session_state[MONITOR_STATE_KEY].perform_scan()
            
            with live_placeholder.container():
                st.subheader("📡 Real-Time Network Feed")
                _render_network_table(scored, is_live=True)
                
                # --- SECURITY SUMMARY SECTION ---
                st.subheader("🛡️ Security Analyzer Summary")
                sec_counts = {
                    "Secure": len([n for n in scored if n.get("security_level") == "Secure"]),
                    "Moderate": len([n for n in scored if n.get("security_level") == "Moderate"]),
                    "Unsafe": len([n for n in scored if n.get("security_level") == "Unsafe"]),
                }
                
                m1, m2, m3, m4 = st.columns(4)
                m1.metric("Total", len(scored))
                m2.metric("Secure", sec_counts["Secure"], delta_color="normal")
                m3.metric("Moderate", sec_counts["Moderate"], delta_color="off")
                m4.metric("Unsafe", sec_counts["Unsafe"], delta="-!!", delta_color="inverse")
                
                st.divider()
                col1, col2 = st.columns(2)
                with col1:
                    _render_alerts(scored)
                with col2:
                    st.metric("Risk Level", len([n for n in scored if n.get("risk_label") != "Safe"]), label_visibility="visible")
            
            time.sleep(5)
            # Short rerun to check toggle state
            if not live_toggle:
                break
    else:
        # Static Display
        networks = st.session_state.get(SESSION_HISTORY_KEY, [])
        st.subheader("🔍 Scan Results")
        _render_network_table(networks)
        
        if networks:
            st.divider()
            st.subheader("📊 Threat Analysis")
            _render_alerts(networks)

    # History in sidebar
    st.sidebar.markdown("---")
    if st.sidebar.button("Clear History"):
        st.session_state[SESSION_HISTORY_KEY] = []
        st.session_state[MONITOR_STATE_KEY].is_first_scan = True

if __name__ == "__main__":
    main()
