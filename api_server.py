from flask import Flask, jsonify, render_template
from flask_cors import CORS
import os
import sys

# Add the project root to path so we can import backend/database
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from backend.wifi_scanner import scan_networks
from backend.detection_engine import detect_suspicious_networks, compare_to_history
from backend.risk_analyzer import score_networks
from database.database import fetch_recent_scans

app = Flask(__name__, 
            template_folder='frontend/templates',
            static_folder='frontend/static')
CORS(app)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['GET'])
def run_scan():
    try:
        # Get scan results
        raw = scan_networks()
        # For simplicity in API, we'll just score the current scan
        # Real-time comparison would require session state or DB history
        recent = fetch_recent_scans(10)
        detected = detect_suspicious_networks(raw)
        scored = score_networks(detected)
        
        return jsonify({
            "status": "success",
            "networks": scored,
            "count": len(scored)
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/history', methods=['GET'])
def get_history():
    try:
        history = fetch_recent_scans(50)
        return jsonify({
            "status": "success",
            "history": history
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

if __name__ == '__main__':
    # Running on port 5000 by default
    app.run(host='0.0.0.0', port=5000, debug=True)
