import time, random, requests


API_URL = "http://127.0.0.1:5000/api/scan"

BASELINE_SCANS = [{"ssid":"Home_Fiber_2.4G", "bssid": "10:20:30:40:50:01", "rssi": -52, "encryption": "WPA2", "channel": 1},
                 {"ssid":"PLDT_Home_WiFi", "bssid": "10:20:30:40:50:02", "rssi": -64, "encryption": "WPA2", "channel": 6},
                 {"ssid":"Free_Mall_WiFi", "bssid": "AA:BB:CC:11:22:33", "rssi": -58, "encryption": "OPEN", "channel": 11},
                ]

ATTACK_SCANS = [{"ssid":"Home_Fiber_2.4G", "bssid": "DE:AD:BE:EF:00:99", "rssi": -52, "encryption": "WPA2", "channel": 1},
                {"ssid":"PLDT_Home_WiFi", "bssid": "10:20:30:40:50:02", "rssi": -35, "encryption": "WPA2", "channel": 6},
                ]



def send_scan(scan_dict):
    payload = scan_dict.copy()
    payload["rssi"] += random.randint(-2, 2 )

    try:
        response = requests.post(API_URL, json=payload, timeout=5) 
        data = response.json()
        print(f"{payload['ssid']} {response.status_code} {data.get('alerts')}")
    except requests.RequestException as e:
        print("Request Failed:", e)

if __name__ == "__main__":
    cycle = 1
    while True:
        for scan in BASELINE_SCANS:
            send_scan(scan)
        if cycle % 3 == 0:
            for Ascan in ATTACK_SCANS:
                send_scan(Ascan)
        cycle += 1
        time.sleep(5)