# wifi_scanner.py
import subprocess
import re

# small local OUI sample map (expand as you like)
OUI_SAMPLE = {
    "44:65:0d": "Apple, Inc.",
    "00:1a:2b": "Cisco Systems",
    "b8:27:eb": "Raspberry Pi Foundation",
    "60:eb:69": "Intel Corporation",
    "fc:ec:da": "TP-LINK TECHNOLOGIES CO.,LTD.",
    "3c:5a:b4": "Samsung Electronics",
    # add more common OUIs you want to recognize (lowercase, no separators)
}

def lookup_vendor_local(mac):
    """Lookup MAC vendor from small local table. mac expected as 'aa:bb:cc:dd:ee:ff'"""
    if not mac:
        return None
    prefix = mac.replace('-', ':').lower().split(':')[0:3]
    key = ':'.join(prefix)
    # normalize to only hex pairs without separators
    compact = ''.join(prefix)
    # try both 'aa:bb:cc' and 'aabbcc' forms
    if key in OUI_SAMPLE:
        return OUI_SAMPLE[key]
    if compact in OUI_SAMPLE:
        return OUI_SAMPLE[compact]
    # try matching by first 3 pairs collapsed to lowercase without separators
    k2 = ':'.join(prefix)
    return OUI_SAMPLE.get(k2)

def scan_available_networks_windows():
    """
    Use `netsh wlan show networks mode=bssid` to list visible networks.
    Returns list of dicts:
      {ssid, bssids, signal_percent, signal_dbm, encryption, channel (int or None), vendor_map}
    """
    try:
        out = subprocess.check_output(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            text=True, encoding="utf-8", errors="ignore"
        )
    except subprocess.CalledProcessError:
        return []

    networks = []
    current = {}
    # Parse line-by-line; netsh prints "SSID 1 : <name>", "BSSID 1 : <mac>", "Signal : 78%", "Channel : 11"
    for raw in out.splitlines():
        line = raw.strip()
        m_ssid = re.match(r"^SSID\s+\d+\s+:\s+(.*)$", line)
        if m_ssid:
            if current.get("ssid"):
                networks.append(current)
            current = {"ssid": m_ssid.group(1).strip(), "bssids": [], "signal_percent": None, "encryption": None, "channel": None}
            continue

        m_bssid = re.match(r"^BSSID\s+\d+\s+:\s+([0-9A-Fa-f:-]+)$", line)
        if m_bssid and current:
            current["bssids"].append(m_bssid.group(1).strip().lower())
            continue

        m_sig = re.match(r"^Signal\s+:\s+(\d+)%$", line)
        if m_sig and current:
            try:
                current["signal_percent"] = int(m_sig.group(1))
            except:
                current["signal_percent"] = None
            continue

        m_auth = re.match(r"^(Authentication|Authentication\s*:\s*)[: ]*\s*(.+)$", line)
        if m_auth and current:
            # sometimes netsh shows "Authentication : WPA2-Personal"
            current["encryption"] = m_auth.group(2).strip() if m_auth.group(2) else current.get("encryption")
            continue

        m_channel = re.match(r"^Channel\s+:\s+(\d+)$", line)
        if m_channel and current:
            try:
                current["channel"] = int(m_channel.group(1))
            except:
                current["channel"] = None
            continue

    # append last
    if current.get("ssid"):
        networks.append(current)

    # Normalize & compute signal_dbm, vendor lookup, band
    normalized = []
    for n in networks:
        sig_pct = n.get("signal_percent")
        sig_dbm = None
        if sig_pct is not None:
            # map 0..100% -> -100..-50 dBm (approx)
            sig_dbm = -100 + (sig_pct * 50.0 / 100.0)

        channel = n.get("channel")
        # map channel to band
        band = None
        if channel is not None:
            if 1 <= channel <= 14:
                band = "2.4GHz"
            elif 36 <= channel <= 165:
                band = "5GHz"
            else:
                band = "Unknown"

        # vendor lookup for each BSSID (use first vendor found)
        vendor_map = []
        for b in n.get("bssids", []):
            v = lookup_vendor_local(b)
            vendor_map.append({"bssid": b, "vendor": v or "Unknown"})

        normalized.append({
            "ssid": n.get("ssid"),
            "bssids": n.get("bssids") or [],
            "signal_percent": n.get("signal_percent"),
            "signal_dbm": sig_dbm,
            "encryption": n.get("encryption") or "Unknown",
            "channel": channel,
            "band": band,
            "vendors": vendor_map
        })
    return normalized

# public function used by app
def scan():
    return scan_available_networks_windows()
