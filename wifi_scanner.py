# wifi_scanner.py
import subprocess
import re
import os

def load_vendor_map():
    """
    Load vendor map from vendor_oui.txt placed next to this file.
    Acceptable lines:
      44:65:0D  Apple, Inc.
      0065B3  Some Vendor
    Comments (#) and blank lines ignored.
    """
    vendor_map = {}
    fname = os.path.join(os.path.dirname(__file__), "vendor_oui.txt")
    try:
        with open(fname, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) < 2:
                    continue
                prefix = parts[0].upper().replace("-", ":")
                # normalize AABBCC -> AA:BB:CC
                if len(prefix) == 6 and ":" not in prefix:
                    prefix = ":".join([prefix[i:i+2] for i in range(0, 6, 2)])
                # store both normalized forms (with and without colons) for easier lookup
                prefix_colon = prefix
                prefix_nocolon = prefix.replace(":", "")
                vendor = " ".join(parts[1:]).strip()
                vendor_map[prefix_colon] = vendor
                vendor_map[prefix_nocolon] = vendor
    except Exception:
        # If file missing or unreadable, vendor_map stays empty.
        pass
    return vendor_map

VENDOR_MAP = load_vendor_map()

def lookup_vendor_local(mac):
    """
    Lookup vendor for a MAC. Try both 'AA:BB:CC' and 'AABBCC' forms.
    Returns vendor string or 'Unknown'.
    """
    if not mac:
        return "Unknown"
    m = mac.upper().replace("-", ":")
    parts = m.split(":")
    if len(parts) < 3:
        return "Unknown"
    prefix_colon = ":".join(parts[0:3])
    prefix_nocolon = "".join(parts[0:3])
    # try colon form then no-colon form
    return VENDOR_MAP.get(prefix_colon) or VENDOR_MAP.get(prefix_nocolon) or "Unknown"

def scan_available_networks_windows():
    """
    Run `netsh wlan show networks mode=bssid` and parse output into:
      { ssid, bssids, signal_percent, signal_dbm, encryption, channel, band, vendors }
    """
    try:
        out = subprocess.check_output(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            text=True, encoding="utf-8", errors="ignore"
        )
    except Exception:
        return []

    networks = []
    current = None

    for raw in out.splitlines():
        line = raw.strip()

        # SSID line
        m_ssid = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line, re.IGNORECASE)
        if m_ssid:
            if current and current.get("ssid"):
                networks.append(current)
            ss = m_ssid.group(1).strip()
            current = {
                "ssid": ss or "(hidden)",
                "bssids": [],
                "signal_percent": None,
                "encryption": None,
                "channel": None,
                "radio": None
            }
            continue

        if current is None:
            continue

        # BSSID
        m_bssid = re.match(r"^BSSID\s+\d+\s*:\s*([0-9A-Fa-f:-]+)$", line)
        if m_bssid:
            current["bssids"].append(m_bssid.group(1).strip().lower())
            continue

        # Signal
        m_sig = re.match(r"^Signal\s*:\s*(\d+)%", line, re.IGNORECASE)
        if m_sig:
            try:
                current["signal_percent"] = int(m_sig.group(1))
            except:
                current["signal_percent"] = None
            continue

        # Authentication/Encryption
        m_auth = re.match(r"^Authentication\s*:\s*(.+)$", line, re.IGNORECASE)
        if m_auth:
            current["encryption"] = m_auth.group(1).strip()
            continue

        # Channel
        m_ch = re.match(r"^Channel\s*:\s*(\d+)", line, re.IGNORECASE)
        if m_ch:
            try:
                current["channel"] = int(m_ch.group(1))
            except:
                current["channel"] = None
            continue

        # Radio type (802.11n/ac/ax etc)
        m_radio = re.match(r"^Radio type\s*:\s*(.+)$", line, re.IGNORECASE)
        if m_radio:
            current["radio"] = m_radio.group(1).strip()
            continue

    # append last
    if current and current.get("ssid"):
        networks.append(current)

    normalized = []
    for n in networks:
        sp = n.get("signal_percent")
        sig_dbm = None
        if sp is not None:
            try:
                sig_dbm = -100 + (sp * 50.0 / 100.0)  # map 0..100 -> -100..-50
            except:
                sig_dbm = None

        ch = n.get("channel")
        band = None
        if ch is not None:
            if 1 <= ch <= 14:
                band = "2.4GHz"
            elif 36 <= ch <= 165:
                band = "5GHz"
            else:
                band = "Unknown"
        else:
            radio = (n.get("radio") or "").lower()
            if any(x in radio for x in ["802.11n", "802.11g", "802.11b"]):
                band = "2.4GHz"
            elif any(x in radio for x in ["802.11ac", "802.11a", "802.11ax"]):
                band = "5GHz"
            else:
                band = "Unknown"

        # vendor lookup per bssid
        vendors = []
        for b in (n.get("bssids") or []):
            vendors.append({"bssid": b, "vendor": lookup_vendor_local(b)})

        normalized.append({
            "ssid": n.get("ssid"),
            "bssids": n.get("bssids") or [],
            "signal_percent": n.get("signal_percent"),
            "signal_dbm": sig_dbm,
            "encryption": n.get("encryption") or "Unknown",
            "channel": ch,
            "band": band,
            "vendors": vendors
        })

    return normalized

def scan():
    return scan_available_networks_windows()

if __name__ == "__main__":
    import json
    print(json.dumps(scan(), indent=2))
