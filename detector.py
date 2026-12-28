from database import insert_scan 

#weak encryption detector
def analyze_scan(scan_data):
    insert_scan(scan_data)
    encryption = (scan_data.get("encryption") or "").upper().strip()

    triggered_alerts = []

    if encryption in ("OPEN", "NONE", "WEP"):
        alert = {"threat_type":"INSECURE_NETWORK",
                 "ssid": scan_data.get("ssid"),
                 "bssid": scan_data.get("bssid"),
                 "details": f" {encryption} encryption is weak or missing"}
        triggered_alerts.append(alert)
    
    return triggered_alerts

#to test, run the dummy data below and it should print the triggered_alerts list
# print(analyze_scan(scan_data={"ssid": "Cafe_FreeWifi",
#                        "bssid": "00:00:00:00:00:01",
#                        "rssi" : 0,
#                        "encryption" : "none",
#                        "channel" : 0}))
#if you were to change the encryption to something better like WPA2 it will return an empty list
