from flask import Flask, request, jsonify, render_template
from database import init_db, get_recent_scans, get_recent_alerts
from detector import analyze_scan
from simulator import BASELINE_SCANS, ATTACK_SCANS

app = Flask(__name__)
init_db()



@app.route("/api/scan", methods=["POST"])
def receive_scan():
    scan_data = request.get_json(silent=True)
    
    if not isinstance(scan_data, dict) or not(scan_data.get("bssid") or "").strip():
        return jsonify({"error": "Invalid payload or missing BSSID"}), 400

    alerts = analyze_scan(scan_data)

    return jsonify({"status": "ok", "alerts": alerts }), 201



@app.route("/api/scans", methods=["GET"])
def display_network():
    return jsonify(get_recent_scans()), 200



@app.route("/api/alerts", methods=["GET"])
def display_alerts():
    return jsonify(get_recent_alerts()), 200



@app.route("/", methods=["GET"])
def dashboard():
    return render_template("index.html")



@app.route("/api/simulate", methods=["POST"])
def simulate_atttack():
    for scan in BASELINE_SCANS + ATTACK_SCANS:
        analyze_scan(scan)
    return jsonify({"status": "simulated"}), 200
        



if __name__ == "__main__":
    app.run(host="0.0.0.0", port="5000", debug=True)