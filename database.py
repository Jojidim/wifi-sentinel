import sqlite3
from datetime import datetime

def init_db():
    db = sqlite3.connect("sentinel.db")
    query = db.cursor()
    query.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, ssid TEXT DEFAULT '', bssid TEXT, rssi INTEGER, encryption TEXT, channel INTEGER, timestamp TEXT )") 
    query.execute("CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, threat_type TEXT, ssid TEXT DEFAULT'', bssid TEXT, details TEXT, timestamp TEXT )") 
    db.commit()
    db.close()

def insert_scan(scan_data):
    t = datetime.now()
    now = t.isoformat()

    db = sqlite3.connect("sentinel.db")
    query = db.cursor() 

    query.execute("INSERT INTO scans (ssid, bssid, rssi, encryption, channel, timestamp) VALUES (?, ?, ?, ?, ?, ?)", (scan_data.get("ssid"), scan_data.get("bssid"), scan_data.get("rssi"), scan_data.get("encryption"), scan_data.get("channel"), now))

    db.commit()
    lastid = query.lastrowid
    db.close()

    return lastid

# # test it by passing the dummy data below:
# init_db()
# print(insert_scan(scan_data={"ssid": "Cafe_FreeWifi",
#                        "bssid": "00:00:00:00:00:01",
#                        "rssi" : 0,
#                        "encryption" : "WEP",
#                        "channel" : 0}))
#then cjeck the db file if it's there and that the information is correct




def get_scans_by_ssid(ssid):
    db = sqlite3.connect("sentinel.db")
    db.row_factory = sqlite3.Row 
    query = db.cursor() 

    query.execute("SELECT * FROM scans WHERE ssid = ? ORDER BY id ASC", (ssid,) ) 

    ssidRows=query.fetchall()

    results = []
    for row in ssidRows:
        results.append(dict(row))

    db.close()

    return(results)





