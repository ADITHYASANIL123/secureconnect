import subprocess
import datetime
from flask import Flask, jsonify, render_template

app = Flask(__name__)

def scan_wifi():
    """Scan available Wi-Fi networks using Windows netsh command."""
    try:
        result = subprocess.run(["netsh", "wlan", "show", "networks", "mode=bssid"],
                                capture_output=True, text=True, check=True)
        output = result.stdout
        networks = []
        current = {}

        for line in output.splitlines():
            line = line.strip()

            if line.startswith("SSID "):
                if current:
                    networks.append(current)
                current = {"ssid": line.split(" : ")[1], "bssids": [], "reasons": []}
            elif line.startswith("BSSID "):
                bssid = line.split(" : ")[1]
                current["bssids"].append(bssid)
            elif "Signal" in line:
                current["signal_percent"] = int(line.split(" : ")[1].replace("%", "").strip())
            elif "Radio type" in line:
                current["band"] = line.split(" : ")[1]
            elif "Authentication" in line:
                current["encryption"] = line.split(" : ")[1]
            elif "Channel" in line:
                current["channel"] = int(line.split(" : ")[1])
        if current:
            networks.append(current)

        return networks
    except Exception as e:
        print("Scan failed:", e)
        return []

def score_network(n):
    """Assign safety score (same logic as before)."""
    score = 100
    reasons = []
    enc = n.get("encryption", "").lower()

    # Encryption check
    if "wpa3" in enc:
        pass
    elif "wpa2" in enc:
        score -= 10
        reasons.append("Uses WPA2 instead of WPA3.")
    elif "wpa" in enc:
        score -= 25
        reasons.append("Outdated WPA encryption.")
    elif "wep" in enc:
        score -= 40
        reasons.append("Very weak WEP encryption.")
    elif "open" in enc:
        score -= 60
        reasons.append("Open network — unprotected.")

    # Signal check
    if n.get("signal_percent", 0) < 40:
        score -= 10
        reasons.append("Weak signal (possible instability).")

    score = max(0, min(100, score))
    return score, reasons

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan")
def scan():
    networks = scan_wifi()
    results = []
    for n in networks:
        s, reasons = score_network(n)
        results.append({**n, "score": s, "reasons": reasons})
    return jsonify({
        "timestamp": datetime.datetime.now().isoformat(timespec='seconds'),
        "networks": results
    })

if __name__ == "__main__":
    app.run(debug=True)
