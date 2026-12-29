import requests


fake_wifi = {"ssid": "airportWifi",
             "bssid": "AA:BB:CC:11:22:33",
             "rssi": -45,
             "encryption": "OPEN",
             "channel": 3}




response = requests.post("http://127.0.0.1:5000/api/scan", json=fake_wifi)
print ("Status code:", response.status_code)
print ("Response JSON:", response.json())