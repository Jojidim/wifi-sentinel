import sqlite3
from datetime import datetime


def init_db():
    db = sqlite3.connect("sentinel.db")
    query = db.cursor()
    query.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, ssid TEXT DEFAULT '', bssid TEXT, rssi INTEGER, encryption TEXT, channel INTEGER, timestamp TEXT )") 
    query.execute("CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, threat_type TEXT, ssid TEXT DEFAULT'', bssid TEXT, details TEXT, timestamp TEXT )") 
    db.commit()
    db.close()


#inserts scans to scans db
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


#gets scans via ssid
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


#inserts alert to alert db
def insert_alert(alert_data):
    t = datetime.now()
    now = t.isoformat()

    db = sqlite3.connect("sentinel.db")
    query = db.cursor() 

    query.execute("INSERT INTO alerts (threat_type, ssid, bssid, details, timestamp ) VALUES (?, ?, ?, ?, ?)", (alert_data.get("threat_type"), alert_data.get("ssid"), alert_data.get("bssid"),alert_data.get("details"), now))

    db.commit()
    lastid = query.lastrowid
    db.close()
    return lastid


#gets scans with a default of 50 scans
def get_recent_scans(limit = 50):
    db = sqlite3.connect("sentinel.db")
    db.row_factory = sqlite3.Row 
    query = db.cursor()      

    query.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,) ) 

    ssidRows=query.fetchall()
    
    results = []
    for row in ssidRows:
        results.append(dict(row))
    
    db.close()
    
    return(results)


#gets alerts with a default of 50 alerts
def get_recent_alerts(limit = 50):
    db = sqlite3.connect("sentinel.db")
    db.row_factory = sqlite3.Row
    query = db.cursor()

    query.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit, ))

    ssidRows = query.fetchall()

    results = []
    for row in ssidRows:
        results.append(dict(row))

    db.close()

    return(results)


