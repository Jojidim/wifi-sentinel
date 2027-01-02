
#include <WiFi.h>
#include <HTTPClient.h>

const int LED_PIN = 2;
const int BUZZER_PIN = 4;
const char* ssid = "your_wifi_ssid";
const char* password = "you_wifi_password";
const char* flask_URL = "http://192.168.1.12:5000/api/scan";


String getEncryptionName(wifi_auth_mode_t authMode){
    switch (authMode)
    {
    case WIFI_AUTH_OPEN:
        return "OPEN";
    
    case WIFI_AUTH_WEP:
        return "WEP";
    
    case WIFI_AUTH_WPA_PSK:
        return "WPA";
    
    case WIFI_AUTH_WPA2_PSK:
        return "WPA2";

    case WIFI_AUTH_WPA_WPA2_PSK:
        return "WPA_WPA2";
    
    case WIFI_AUTH_WPA3_PSK:
        return "WPA3";
    
    default:
        return "NOTHING";
    }
}

//Connects ESP32 to wifi
void setup() {
    Serial.begin(115200);
    WiFi.mode(WIFI_STA);
    WiFi.begin(ssid, password);

    while (WiFi.status() != WL_CONNECTED ){
        delay(500);
        Serial.print(".");
    }
    Serial.println("\nConnected to Wi-Fi!");

    pinMode(LED_PIN, OUTPUT);
    pinMode(BUZZER_PIN, OUTPUT);
}

//scans networks every 5 secpnds
void loop() {
    int n = WiFi.scanNetworks();
    for (int i = 0; i < n; i++){
        String netSSID = WiFi.SSID(i);
        String netBSSID = WiFi.BSSIDstr(i);
        int netRSSI = WiFi.RSSI(i);
        int netChannel = WiFi.channel(i);
        String netEnc = getEncryptionName(WiFi.encryptionType(i));
        Serial.println(netSSID + " | " + netBSSID + " | " + String(netRSSI) + " dBm | Ch" + netChannel + " | " + netEnc);
        
        if (WiFi.status() == WL_CONNECTED){
            netSSID.replace("\\", "\\\\");
            netSSID.replace("\"", "\\\"");

            String jsonPayload = "{\"ssid\":\"" + netSSID + "\",\"bssid\":\"" + netBSSID + "\",\"rssi\":" + String(netRSSI) + ",\"channel\":" + String(netChannel) + ",\"encryption\":\"" + netEnc + "\"}";

            HTTPClient http;
            http.begin(flask_URL);
            http.addHeader("Content-Type", "application/json");
            int httpResponseCode = http.POST(jsonPayload);
            String responseBody = http.getString();
            Serial.println("HTTP Response: " + String(httpResponseCode));
            http.end();

            if (responseBody.indexOf("threat_type") != -1){
                digitalWrite(LED_PIN, HIGH);
                digitalWrite(BUZZER_PIN, HIGH);
                delay(300);
                digitalWrite(LED_PIN, LOW);
                digitalWrite(BUZZER_PIN, LOW);
            }

        }
    }

    WiFi.scanDelete();
    delay(5000);
}

