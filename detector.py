from database import insert_scan 

def analyze_scan(scan_data):
    insert_scan(scan_data)
    encryption = (scan_data.get("encryption") or "").upper().strip()

    triggered_alerts = []

    if encryption in ("OPEN", "NONE", "WEP"):
        alert = {"threat_type":"INSECURE_NETWORK",
                 "ssid": scan_data.get("ssid"),
                 "bssid": scan_data.get("bssid"),
                 "details": "encryption is weak or missing"}
        triggered_alerts.append(alert)
    
    return triggered_alerts


