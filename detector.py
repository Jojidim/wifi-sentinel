from database import insert_scan 
from database import get_scans_by_ssid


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
        if bssid not in known_bssid:
            evilTwin_alert = {"threat_type":"EVIL_TWIN",
                 "ssid": scan_data.get("ssid"),
                 "bssid": scan_data.get("bssid"),
                 "details": f" unrecognized BSSID: {bssid} detected for existing SSID: {ssid}"}
            triggered_alerts.append(evilTwin_alert)

    return triggered_alerts


            







#to test, run the dummy data below and it should print the triggered_alerts list
# print(analyze_scan(scan_data={"ssid": "Cafe_FreeWifi",
#                        "bssid": "00:00:00:00:00:01",
#                        "rssi" : 0,
#                        "encryption" : "none",
#                        "channel" : 0}))
#if you were to change the encryption to something better like WPA2 it will return an empty list
