# app.py
from flask import Flask, jsonify, render_template, request
from wifi_scanner import scan
from datetime import datetime

app = Flask(__name__)

def calculate_safety_score(network, all_networks):
    score = 50
    reasons = []

    enc = (network.get("encryption") or "").lower()

    # Encryption (major factor)
    if "wpa3" in enc:
        score += 40
        reasons.append("Uses WPA3 encryption (modern and recommended).")
    elif "wpa2" in enc:
        score += 30
        reasons.append("Uses WPA2 encryption (secure but older than WPA3).")
    elif "wpa" in enc:
        score += 10
        reasons.append("Uses older WPA encryption (less secure).")
    elif "wep" in enc:
        score -= 30
        reasons.append("Uses WEP (very weak — avoid).")
    elif "open" in enc or "none" in enc:
        score -= 50
        reasons.append("No password (Open network) — anyone can intercept traffic.")

    # Signal (percent)
    sp = network.get("signal_percent")
    if sp is None:
        reasons.append("Signal strength unknown.")
    else:
        if sp >= 85:
            score += 10
            reasons.append("Signal is very strong — connection will be stable.")
        elif sp >= 60:
            score += 5
            reasons.append("Signal is moderate — likely OK.")
        elif sp >= 35:
            reasons.append("Signal is weak — connection may be unstable.")
        else:
            score -= 10
            reasons.append("Very weak signal — avoid if you need a reliable connection.")

    # SSID heuristics
    ssid = (network.get("ssid") or "").lower()
    if any(k in ssid for k in ["free", "guest", "public", "open"]):
        score -= 10
        reasons.append("Network name suggests a public/guest hotspot; public networks are risky.")
    if ssid in ("(hidden)", ""):
        score -= 5
        reasons.append("Hidden or missing network name — sometimes used to hide malicious APs.")

    # Duplicate SSID check
    same = [n for n in all_networks if (n.get("ssid") or "") == (network.get("ssid") or "")]
    if len(same) > 1:
        score -= 15
        reasons.append("Multiple access points advertise this same network name — could be multi-AP or an evil twin.")

    # Channel congestion
    ch = network.get("channel")
    if ch is not None:
        same_ch = [n for n in all_networks if n.get("channel") == ch and n.get("channel") is not None]
        congestion = len(same_ch)
        if congestion >= 6:
            score -= 20
            reasons.append(f"Channel {ch} is very crowded with {congestion} APs — interference is high.")
        elif congestion >= 3:
            score -= 8
            reasons.append(f"Channel {ch} is moderately crowded ({congestion} APs).")
        else:
            reasons.append(f"Channel {ch} has low usage ({congestion} APs).")
    else:
        reasons.append("Channel information not available.")

    # Band preference
    band = network.get("band")
    if band == "5GHz":
        score += 5
        reasons.append("5 GHz band — newer and less congested.")
    elif band == "2.4GHz":
        score -= 5
        reasons.append("2.4 GHz band — more crowded and common for older devices.")
    else:
        reasons.append("Frequency band unknown.")

    # Vendor heuristic
    vendors = network.get("vendors", [])
    if vendors:
        first = vendors[0].get("vendor", "Unknown")
        if first != "Unknown":
            reasons.append(f"Router manufacturer detected: {first}.")
        else:
            score -= 5
            reasons.append("Router manufacturer not identified — unknown vendor.")
    else:
        reasons.append("No router vendor information available.")

    score = max(0, min(100, int(score)))

    if score >= 75:
        level = "Secure"
    elif score >= 45:
        level = "Moderate"
        # (level set below if unsafe)
    else:
        level = "Unsafe"

    if level == "Secure":
        summary = "Looks safe to connect (use normal precautions)."
    elif level == "Moderate":
        summary = "Some risks detected; connect only if necessary and use a VPN for sensitive tasks."
    else:
        summary = "High risk — avoid connecting if possible. If you must, enable VPN and disable file sharing."

    return {
        **network,
        "score": score,
        "level": level,
        "reasons": reasons,
        "summary": summary
    }

def demo_evil_twin_networks():
    """
    Return hard-coded networks that demonstrate:
    - A safe home network
    - A risky open hotspot
    - An 'evil twin' pair with same SSID but different BSSIDs/vendors
    """
    return [
        {
            "ssid": "Home_5G",
            "bssids": ["44:65:0d:aa:bb:cc"],
            "signal_percent": 62,
            "signal_dbm": -69,
            "encryption": "WPA2-Personal",
            "channel": 44,
            "band": "5GHz",
            "vendors": [{"bssid": "44:65:0d:aa:bb:cc", "vendor": "Apple, Inc."}]
        },
        {
            "ssid": "Cafe_Free_WiFi",
            "bssids": ["fc:ec:da:11:22:33"],
            "signal_percent": 80,
            "signal_dbm": -60,
            "encryption": "Open",
            "channel": 6,
            "band": "2.4GHz",
            "vendors": [{"bssid": "fc:ec:da:11:22:33", "vendor": "TP-LINK"}]
        },
        {
            # evil twin version of Cafe_Free_WiFi
            "ssid": "Cafe_Free_WiFi",
            "bssids": ["de:ad:be:ef:00:01"],
            "signal_percent": 90,
            "signal_dbm": -55,
            "encryption": "Open",
            "channel": 6,
            "band": "2.4GHz",
            "vendors": [{"bssid": "de:ad:be:ef:00:01", "vendor": "Unknown"}]
        },
        {
            "ssid": "Office-Secure",
            "bssids": ["00:1a:2b:aa:bb:cc"],
            "signal_percent": 48,
            "signal_dbm": -76,
            "encryption": "WPA3-Personal",
            "channel": 1,
            "band": "2.4GHz",
            "vendors": [{"bssid": "00:1a:2b:aa:bb:cc", "vendor": "Cisco Systems"}]
        },
    ]

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan")
def api_scan():
    simulate = request.args.get("simulate")

    if simulate == "evil":
        networks = demo_evil_twin_networks()
    else:
        networks = scan()

    scored = [calculate_safety_score(n, networks) for n in networks]
    scored.sort(key=lambda x: x["score"], reverse=True)
    return jsonify({
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "networks": scored
    })

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
