from database import insert_scan 
from database import get_scans_by_ssid
from database import insert_alert

def analyze_scan(scan_data):

    #gets ssid/bssid from the new scan  
    ssid = (scan_data.get("ssid") or "").strip()  
    bssid = (scan_data.get("bssid") or "").upper().strip()
    
    past_scans = get_scans_by_ssid(ssid) #stores past/known scans from db

    insert_scan(scan_data) #inserts new scan to db


    triggered_alerts = []



#Rule 1: scans for weak encryption
    encryption = (scan_data.get("encryption") or "").upper().strip()

    if encryption in ("OPEN", "NONE", "WEP"):
        alert = {"threat_type":"INSECURE_NETWORK",
                 "ssid": scan_data.get("ssid"),
                 "bssid": scan_data.get("bssid"),
                 "details": f" {encryption} encryption is weak or missing"}
        triggered_alerts.append(alert) #adds to triggered alerts



#Rule 2: scans for Evil Twinnn
    if ssid != "" and past_scans:
       
        known_bssid = set() 

        #gets known bssids
        for scan in past_scans:
           known_bssid.add((scan.get("bssid") or "").upper().strip()) # 

        #if incoming bssids not in known bssids, trigger an alert: 
        if any(b != bssid for b in known_bssid):
            evilTwin_alert = {"threat_type":"EVIL_TWIN",
                 "ssid": scan_data.get("ssid"),
                 "bssid": scan_data.get("bssid"),
                 "details": f" unrecognized BSSID: {bssid} detected for existing SSID: {ssid}"}
            triggered_alerts.append(evilTwin_alert)

    

#Rule 3: Scans for sudden signal spikes                     
    same_bssid_scans = []
    new_rssi = scan_data.get("rssi")
    
    #checks if new bssid is the same as the past bssid
    for scan in past_scans:
        if ((scan.get("bssid") or "").upper().strip()) == bssid: 
            same_bssid_scans.append(scan)

    #gets the last rssi
    if same_bssid_scans and new_rssi is not None:
        last_rssi = same_bssid_scans[-1].get("rssi") 

        #checks for spike then triggers the alert
        if last_rssi is not None and (int(new_rssi) - int(last_rssi)) >= 20:
            signalSpike_alert = {"threat_type":"SIGNAL_SPIKE",
                             "ssid": scan_data.get("ssid"),
                             "bssid": scan_data.get("bssid"),
                             "details": f"Signal jumped from {last_rssi} to {new_rssi}"}
            triggered_alerts.append(signalSpike_alert)





    for alert in triggered_alerts:
        insert_alert(alert)
    
    return triggered_alerts
