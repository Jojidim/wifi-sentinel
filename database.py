#connection of sqlll
import sqlite3

def init_db():
    db = sqlite3.connect("sentinel.db")
    query = db.query()
    query.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, ssid TEXT DEFAULT '', bssid TEXT, rssi INTEGER, encryption, channel, timestamp )") 
    query.execute("CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, threat_type, ssid TEXT DEFAULT' ', bssid TEXT, details, timestamp )") #will finish later

def insert_scan(scan_data):
    scan_data = {"ssid": None,
                 "bssid": None,
                 "rssi": None, 
                 "encryption": None,
                 "channel": None}
    connect =