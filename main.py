import csv
import getpass
import json
import logging
import os
import platform
import socket
import subprocess
import sys
from datetime import datetime
from pathlib import Path

APP_NAME = "OSINT Intelligence WiFi Profile Auditor"
VERSION = "3.0.0"

BASE_DIR = Path(__file__).resolve().parent
EXPORT_DIR = BASE_DIR / "exports"
LOG_DIR = BASE_DIR / "logs"


def ensure_directory(path):
    if path.exists():
        if not path.is_dir():
            raise RuntimeError(f"Path exists but is not a directory: {path}")
        return

    path.mkdir(parents=True, exist_ok=True)


ensure_directory(EXPORT_DIR)
ensure_directory(LOG_DIR)

logging.basicConfig(
    filename=LOG_DIR / "wifi_auditor.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)


def clear():
    os.system("cls" if os.name == "nt" else "clear")


def banner():
    art = [
        r" __        _______ _____ ___ ",
        r" \ \      / /_ _|  ___|_ _|",
        r"  \ \ /\ / / | || |_   | | ",
        r"   \ V  V /  | ||  _|  | | ",
        r"    \_/\_/  |___|_|   |___|",
    ]
    width = 68

    print("=" * width)
    for line in art:
        print(f"{line:^{width}}")
    print(f"{APP_NAME:^{width}}")
    print(f"{'Version ' + VERSION:^{width}}")
    print("=" * width)


def menu_banner():
    print()
    print("+------------------------------------------------------------------+")
    print("|                            MAIN MENU                             |")
    print("+------------------------------------------------------------------+")
    print("|  [1] List Saved Profiles         [9] Export Saved Profiles       |")
    print("|  [2] View Profile Details        [10] Export Scan Results        |")
    print("|  [3] Search Profiles             [11] Export Full Report         |")
    print("|  [4] Scan Nearby Networks        [12] Copy Saved Password        |")
    print("|  [5] Current Connection          [13] Connect to Profile         |")
    print("|  [6] Compare Saved vs Nearby     [14] Disconnect Wi-Fi           |")
    print("|  [7] Security Audit              [15] Delete Saved Profile       |")
    print("|  [8] System Information          [16] Exit                      |")
    print("+------------------------------------------------------------------+")


def is_windows():
    return platform.system().lower() == "windows"


def run_cmd(command):
    try:
        result = subprocess.run(
            command,
            shell=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            capture_output=True,
            check=False,
        )
    except OSError as error:
        logging.error(str(error))
        return ""

    output = (result.stdout or "") + (result.stderr or "")
    if result.returncode != 0:
        logging.error(output)
    return output


def run_action(command):
    try:
        result = subprocess.run(
            command,
            shell=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            capture_output=True,
            check=False,
        )
    except OSError as error:
        logging.error(str(error))
        return False, str(error)

    output = (result.stdout or "") + (result.stderr or "")
    if result.returncode != 0:
        logging.error(output)
        return False, output
    return True, output


def parse_colon_line(line):
    if ":" not in line:
        return None, None

    key, value = line.split(":", 1)
    return key.strip(), value.strip()


def timestamped_path(prefix, suffix):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return EXPORT_DIR / f"{prefix}_{timestamp}.{suffix}"


def yes_no(prompt, default=False):
    suffix = " [Y/n]: " if default else " [y/N]: "
    reply = input(prompt + suffix).strip().lower()

    if not reply:
        return default

    return reply in {"y", "yes"}


def classify_band(channel):
    try:
        channel_number = int(str(channel).strip())
    except ValueError:
        return "Unknown"

    if 1 <= channel_number <= 14:
        return "2.4 GHz"
    if channel_number >= 15:
        return "5/6 GHz"
    return "Unknown"


def signal_to_int(signal):
    digits = "".join(character for character in str(signal) if character.isdigit())
    return int(digits) if digits else -1


def get_profiles():
    output = run_cmd("netsh wlan show profiles")
    profiles = []

    for line in output.splitlines():
        if "All User Profile" in line and ":" in line:
            ssid = line.split(":", 1)[1].strip()
            profiles.append(ssid)

    return profiles


def get_profile_details(ssid):
    output = run_cmd(f'netsh wlan show profile name="{ssid}" key=clear')

    details = {
        "ssid": ssid,
        "authentication": "Unknown",
        "cipher": "Unknown",
        "connection_mode": "Unknown",
        "password": None,
        "raw": output,
    }

    for raw_line in output.splitlines():
        line = raw_line.strip()

        if line.startswith("Authentication") and ":" in line:
            details["authentication"] = line.split(":", 1)[1].strip()
        elif line.startswith("Cipher") and ":" in line:
            details["cipher"] = line.split(":", 1)[1].strip()
        elif line.startswith("Connection mode") and ":" in line:
            details["connection_mode"] = line.split(":", 1)[1].strip()
        elif line.startswith("Key Content") and ":" in line:
            details["password"] = line.split(":", 1)[1].strip()

    return details


def get_available_networks():
    output = run_cmd("netsh wlan show networks mode=bssid")
    networks = []
    current_network = None
    current_bssid = None

    for raw_line in output.splitlines():
        line = raw_line.strip()

        if not line:
            continue

        if line.startswith("SSID ") and " : " in line:
            if current_network:
                if current_bssid:
                    current_network["bssids"].append(current_bssid)
                    current_bssid = None
                networks.append(current_network)

            ssid = line.split(" : ", 1)[1].strip() or "<Hidden>"
            current_network = {
                "ssid": ssid,
                "authentication": "Unknown",
                "encryption": "Unknown",
                "bssids": [],
            }
            continue

        if current_network is None:
            continue

        if line.startswith("Authentication") and " : " in line:
            current_network["authentication"] = line.split(" : ", 1)[1].strip()
        elif line.startswith("Encryption") and " : " in line:
            current_network["encryption"] = line.split(" : ", 1)[1].strip()
        elif line.startswith("BSSID ") and " : " in line:
            if current_bssid:
                current_network["bssids"].append(current_bssid)
            current_bssid = {
                "bssid": line.split(" : ", 1)[1].strip(),
                "signal": "Unknown",
                "radio_type": "Unknown",
                "channel": "Unknown",
                "band": "Unknown",
            }
        elif current_bssid and line.startswith("Signal") and " : " in line:
            current_bssid["signal"] = line.split(" : ", 1)[1].strip()
        elif current_bssid and line.startswith("Radio type") and " : " in line:
            current_bssid["radio_type"] = line.split(" : ", 1)[1].strip()
        elif current_bssid and line.startswith("Channel") and " : " in line:
            current_bssid["channel"] = line.split(" : ", 1)[1].strip()
            current_bssid["band"] = classify_band(current_bssid["channel"])

    if current_network:
        if current_bssid:
            current_network["bssids"].append(current_bssid)
        networks.append(current_network)

    networks.sort(
        key=lambda item: max((signal_to_int(bssid["signal"]) for bssid in item["bssids"]), default=-1),
        reverse=True,
    )
    return networks


def get_current_connection():
    output = run_cmd("netsh wlan show interfaces")

    connection = {
        "name": "Unknown",
        "state": "Disconnected",
        "ssid": None,
        "bssid": None,
        "signal": None,
        "radio_type": None,
        "channel": None,
        "band": None,
        "authentication": None,
        "cipher": None,
        "profile": None,
        "receive_rate": None,
        "transmit_rate": None,
    }

    for raw_line in output.splitlines():
        key, value = parse_colon_line(raw_line.strip())
        if not key:
            continue

        if key == "Name":
            connection["name"] = value
        elif key == "State":
            connection["state"] = value
        elif key == "SSID" and not raw_line.strip().startswith("BSSID"):
            connection["ssid"] = value
        elif key == "BSSID":
            connection["bssid"] = value
        elif key == "Signal":
            connection["signal"] = value
        elif key == "Radio type":
            connection["radio_type"] = value
        elif key == "Channel":
            connection["channel"] = value
            connection["band"] = classify_band(value)
        elif key == "Authentication":
            connection["authentication"] = value
        elif key == "Cipher":
            connection["cipher"] = value
        elif key == "Profile":
            connection["profile"] = value
        elif key == "Receive rate (Mbps)":
            connection["receive_rate"] = value
        elif key == "Transmit rate (Mbps)":
            connection["transmit_rate"] = value

    return connection


def collect_all_profiles():
    return [get_profile_details(ssid) for ssid in get_profiles()]


def annotate_networks(networks):
    saved_profiles = set(get_profiles())

    for network in networks:
        network["saved"] = network["ssid"] in saved_profiles
        strongest_signal = max((signal_to_int(item["signal"]) for item in network["bssids"]), default=-1)
        network["strongest_signal"] = strongest_signal

    return networks


def audit_profile(details):
    findings = []
    score = 0

    authentication = details["authentication"].lower()
    cipher = details["cipher"].lower()
    password = details["password"]

    if "open" in authentication:
        score += 90
        findings.append("Open network with no authentication")
    elif "wep" in authentication or "wep" in cipher:
        score += 80
        findings.append("Legacy WEP protection is weak")
    elif "wpa3" in authentication:
        score += 10
        findings.append("WPA3 detected")
    elif "wpa2" in authentication:
        score += 25
        findings.append("WPA2 detected")
    else:
        score += 50
        findings.append("Unknown or uncommon authentication type")

    if password and len(password) < 12:
        score += 20
        findings.append("Saved password is shorter than 12 characters")
    elif password:
        findings.append("Saved password length looks reasonable")
    elif "open" not in authentication:
        score += 15
        findings.append("Protected network has no recoverable saved password")

    if "tkip" in cipher:
        score += 20
        findings.append("TKIP cipher is outdated")
    elif "ccmp" in cipher or "aes" in cipher:
        findings.append("Modern cipher detected")

    score = min(score, 100)

    if score >= 70:
        risk = "High"
    elif score >= 40:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "ssid": details["ssid"],
        "score": score,
        "risk": risk,
        "findings": findings,
    }


def print_profile(details, reveal=False):
    print("\n" + "=" * 60)
    print(f"SSID            : {details['ssid']}")
    print(f"Authentication  : {details['authentication']}")
    print(f"Cipher          : {details['cipher']}")
    print(f"Connection Mode : {details['connection_mode']}")

    if details["password"]:
        hidden_password = "*" * len(details["password"])
        print(f"Password        : {details['password'] if reveal else hidden_password}")
    else:
        print("Password        : Not available")

    print("=" * 60)


def print_audit_result(result):
    print("\n" + "=" * 60)
    print(f"SSID       : {result['ssid']}")
    print(f"Risk Level : {result['risk']}")
    print(f"Risk Score : {result['score']}/100")
    print("Findings   :")
    for finding in result["findings"]:
        print(f"- {finding}")
    print("=" * 60)


def list_profiles():
    profiles = get_profiles()

    if not profiles:
        print("No saved Wi-Fi profiles found.")
        return

    print("\nSaved Wi-Fi Profiles\n")
    for index, ssid in enumerate(profiles, 1):
        print(f"[{index}] {ssid}")


def scan_networks():
    networks = annotate_networks(get_available_networks())

    if not networks:
        print("No nearby Wi-Fi networks found.")
        return

    print("\nAvailable Wi-Fi Networks")
    print("=" * 76)

    for index, network in enumerate(networks, 1):
        strongest_signal = "Unknown"
        strongest_channel = "Unknown"
        strongest_band = "Unknown"
        radio_type = "Unknown"

        if network["bssids"]:
            strongest_bssid = max(network["bssids"], key=lambda item: signal_to_int(item["signal"]))
            strongest_signal = strongest_bssid["signal"]
            strongest_channel = strongest_bssid["channel"]
            strongest_band = strongest_bssid["band"]
            radio_type = strongest_bssid["radio_type"]

        status = "Saved" if network["saved"] else "Not Saved"
        print(f"[{index}] SSID           : {network['ssid']}")
        print(f"    Status         : {status}")
        print(f"    Authentication : {network['authentication']}")
        print(f"    Encryption     : {network['encryption']}")
        print(f"    Access Points  : {len(network['bssids'])}")
        print(f"    Strongest RSSI : {strongest_signal}")
        print(f"    Radio Type     : {radio_type}")
        print(f"    Channel / Band : {strongest_channel} / {strongest_band}")

        for bssid in network["bssids"]:
            print(
                f"    - {bssid['bssid']} | "
                f"Signal {bssid['signal']} | "
                f"{bssid['radio_type']} | "
                f"Channel {bssid['channel']} ({bssid['band']})"
            )

        print("-" * 76)


def current_connection():
    connection = get_current_connection()

    print("\nCurrent Wi-Fi Connection")
    print("=" * 60)
    print(f"Interface      : {connection['name']}")
    print(f"State          : {connection['state']}")

    if not connection["ssid"]:
        print("SSID           : Not connected")
        print("=" * 60)
        return

    print(f"SSID           : {connection['ssid']}")
    print(f"BSSID          : {connection['bssid'] or 'Unknown'}")
    print(f"Profile        : {connection['profile'] or 'Unknown'}")
    print(f"Signal         : {connection['signal'] or 'Unknown'}")
    print(f"Radio Type     : {connection['radio_type'] or 'Unknown'}")
    print(f"Channel        : {connection['channel'] or 'Unknown'}")
    print(f"Band           : {connection['band'] or 'Unknown'}")
    print(f"Authentication : {connection['authentication'] or 'Unknown'}")
    print(f"Cipher         : {connection['cipher'] or 'Unknown'}")
    print(f"Receive Rate   : {connection['receive_rate'] or 'Unknown'} Mbps")
    print(f"Transmit Rate  : {connection['transmit_rate'] or 'Unknown'} Mbps")
    print("=" * 60)


def compare_saved_vs_nearby():
    networks = annotate_networks(get_available_networks())

    if not networks:
        print("No nearby Wi-Fi networks found.")
        return

    saved_count = sum(1 for network in networks if network["saved"])
    nearby_only = len(networks) - saved_count

    print("\nSaved vs Nearby Comparison")
    print("=" * 60)
    print(f"Nearby networks  : {len(networks)}")
    print(f"Already saved    : {saved_count}")
    print(f"Not yet saved    : {nearby_only}")
    print("=" * 60)

    for network in networks:
        label = "MATCH" if network["saved"] else "NEW"
        signal = max((bssid["signal"] for bssid in network["bssids"]), default="Unknown")
        print(f"[{label}] {network['ssid']} | {network['authentication']} | {signal}")


def choose_profile(profiles, prompt):
    if not profiles:
        return None

    for index, ssid in enumerate(profiles, 1):
        print(f"[{index}] {ssid}")

    try:
        choice = int(input(f"\n{prompt} ").strip())
        return profiles[choice - 1]
    except (ValueError, IndexError):
        print("Invalid selection.")
        return None


def view_profile():
    profiles = get_profiles()

    if not profiles:
        print("No profiles found.")
        return

    print("\nSaved Wi-Fi Profiles\n")
    ssid = choose_profile(profiles, "Select profile number:")
    if not ssid:
        return

    details = get_profile_details(ssid)
    reveal = yes_no("Reveal the saved password?")
    print_profile(details, reveal=reveal)


def search_profiles():
    query = input("\nSearch SSID: ").strip().lower()

    if not query:
        print("Search cannot be empty.")
        return

    profiles = get_profiles()
    matches = [ssid for ssid in profiles if query in ssid.lower()]

    if not matches:
        print("No matching profiles found.")
        return

    print("\nMatches\n")
    for index, ssid in enumerate(matches, 1):
        print(f"[{index}] {ssid}")


def export_saved_profiles_json():
    data = collect_all_profiles()
    path = timestamped_path("wifi_profiles", "json")

    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)

    print(f"\nJSON export saved: {path}")


def export_saved_profiles_csv():
    data = collect_all_profiles()
    path = timestamped_path("wifi_profiles", "csv")

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=["ssid", "authentication", "cipher", "connection_mode", "password"],
        )
        writer.writeheader()

        for item in data:
            writer.writerow(
                {
                    "ssid": item["ssid"],
                    "authentication": item["authentication"],
                    "cipher": item["cipher"],
                    "connection_mode": item["connection_mode"],
                    "password": item["password"] or "",
                }
            )

    print(f"\nCSV export saved: {path}")


def export_saved_profiles_txt():
    data = collect_all_profiles()
    path = timestamped_path("wifi_profiles", "txt")

    with open(path, "w", encoding="utf-8") as file:
        file.write(f"{APP_NAME} v{VERSION}\n")
        file.write(f"Generated: {datetime.now()}\n")
        file.write(f"Host: {socket.gethostname()}\n")
        file.write(f"User: {getpass.getuser()}\n")
        file.write("=" * 60 + "\n\n")

        for item in data:
            file.write(f"SSID            : {item['ssid']}\n")
            file.write(f"Authentication  : {item['authentication']}\n")
            file.write(f"Cipher          : {item['cipher']}\n")
            file.write(f"Connection Mode : {item['connection_mode']}\n")
            file.write(f"Password        : {item['password'] or 'Not available'}\n")
            file.write("-" * 60 + "\n")

    print(f"\nTXT export saved: {path}")


def flatten_scan_results(networks):
    rows = []

    for network in networks:
        if not network["bssids"]:
            rows.append(
                {
                    "ssid": network["ssid"],
                    "saved": network["saved"],
                    "authentication": network["authentication"],
                    "encryption": network["encryption"],
                    "bssid": "",
                    "signal": "",
                    "radio_type": "",
                    "channel": "",
                    "band": "",
                }
            )
            continue

        for bssid in network["bssids"]:
            rows.append(
                {
                    "ssid": network["ssid"],
                    "saved": network["saved"],
                    "authentication": network["authentication"],
                    "encryption": network["encryption"],
                    "bssid": bssid["bssid"],
                    "signal": bssid["signal"],
                    "radio_type": bssid["radio_type"],
                    "channel": bssid["channel"],
                    "band": bssid["band"],
                }
            )

    return rows


def export_scan_results_json():
    networks = annotate_networks(get_available_networks())
    path = timestamped_path("wifi_scan", "json")

    with open(path, "w", encoding="utf-8") as file:
        json.dump(networks, file, indent=4)

    print(f"\nJSON scan export saved: {path}")


def export_scan_results_csv():
    networks = annotate_networks(get_available_networks())
    rows = flatten_scan_results(networks)
    path = timestamped_path("wifi_scan", "csv")

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "ssid",
                "saved",
                "authentication",
                "encryption",
                "bssid",
                "signal",
                "radio_type",
                "channel",
                "band",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nCSV scan export saved: {path}")


def export_scan_results_txt():
    networks = annotate_networks(get_available_networks())
    path = timestamped_path("wifi_scan", "txt")

    with open(path, "w", encoding="utf-8") as file:
        file.write(f"{APP_NAME} - Scan Results\n")
        file.write(f"Generated: {datetime.now()}\n")
        file.write("=" * 76 + "\n\n")

        for network in networks:
            file.write(f"SSID           : {network['ssid']}\n")
            file.write(f"Saved Profile  : {'Yes' if network['saved'] else 'No'}\n")
            file.write(f"Authentication : {network['authentication']}\n")
            file.write(f"Encryption     : {network['encryption']}\n")
            file.write(f"Access Points  : {len(network['bssids'])}\n")

            for bssid in network["bssids"]:
                file.write(
                    f"  - {bssid['bssid']} | {bssid['signal']} | "
                    f"{bssid['radio_type']} | Channel {bssid['channel']} ({bssid['band']})\n"
                )

            file.write("-" * 76 + "\n")

    print(f"\nTXT scan export saved: {path}")


def export_full_report():
    report = {
        "generated_at": datetime.now().isoformat(),
        "host": socket.gethostname(),
        "user": getpass.getuser(),
        "current_connection": get_current_connection(),
        "saved_profiles": collect_all_profiles(),
        "nearby_networks": annotate_networks(get_available_networks()),
    }
    path = timestamped_path("wifi_full_report", "json")

    with open(path, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print(f"\nFull report saved: {path}")


def export_saved_profiles_menu():
    print("\nExport Saved Profiles")
    print("[1] JSON")
    print("[2] CSV")
    print("[3] TXT")
    print("[4] All Formats")

    choice = input("\nSelect export option: ").strip()

    if choice == "1":
        export_saved_profiles_json()
    elif choice == "2":
        export_saved_profiles_csv()
    elif choice == "3":
        export_saved_profiles_txt()
    elif choice == "4":
        export_saved_profiles_json()
        export_saved_profiles_csv()
        export_saved_profiles_txt()
    else:
        print("Invalid option.")


def export_scan_results_menu():
    print("\nExport Scan Results")
    print("[1] JSON")
    print("[2] CSV")
    print("[3] TXT")
    print("[4] All Formats")

    choice = input("\nSelect export option: ").strip()

    if choice == "1":
        export_scan_results_json()
    elif choice == "2":
        export_scan_results_csv()
    elif choice == "3":
        export_scan_results_txt()
    elif choice == "4":
        export_scan_results_json()
        export_scan_results_csv()
        export_scan_results_txt()
    else:
        print("Invalid option.")


def copy_password():
    profiles = get_profiles()

    if not profiles:
        print("No profiles found.")
        return

    print("\nSaved Wi-Fi Profiles\n")
    ssid = choose_profile(profiles, "Select profile number:")
    if not ssid:
        return

    details = get_profile_details(ssid)

    if not details["password"]:
        print("No password available for this profile.")
        return

    try:
        subprocess.run(
            "clip",
            input=details["password"],
            text=True,
            shell=True,
            check=True,
        )
        print("Password copied to clipboard.")
    except Exception as error:
        logging.error(str(error))
        print("Failed to copy password.")


def connect_to_profile():
    profiles = get_profiles()

    if not profiles:
        print("No saved profiles found.")
        return

    print("\nSaved Wi-Fi Profiles\n")
    ssid = choose_profile(profiles, "Select profile number to connect:")
    if not ssid:
        return

    success, output = run_action(f'netsh wlan connect name="{ssid}"')
    if success:
        print(f"Connection request sent for profile: {ssid}")
    else:
        print(output or "Failed to connect to the selected profile.")


def disconnect_wifi():
    if not yes_no("Disconnect the current Wi-Fi connection?"):
        print("Disconnect cancelled.")
        return

    success, output = run_action("netsh wlan disconnect")
    if success:
        print("Wi-Fi disconnected.")
    else:
        print(output or "Failed to disconnect Wi-Fi.")


def delete_profile():
    profiles = get_profiles()

    if not profiles:
        print("No saved profiles found.")
        return

    print("\nSaved Wi-Fi Profiles\n")
    ssid = choose_profile(profiles, "Select profile number to delete:")
    if not ssid:
        return

    if not yes_no(f'Delete saved profile "{ssid}"?'):
        print("Delete cancelled.")
        return

    success, output = run_action(f'netsh wlan delete profile name="{ssid}"')
    if success:
        print(f'Profile deleted: "{ssid}"')
    else:
        print(output or "Failed to delete the selected profile.")


def security_audit():
    profiles = collect_all_profiles()

    if not profiles:
        print("No profiles found.")
        return

    results = [audit_profile(profile) for profile in profiles]
    results.sort(key=lambda item: item["score"], reverse=True)

    high_risk = sum(1 for item in results if item["risk"] == "High")
    medium_risk = sum(1 for item in results if item["risk"] == "Medium")
    low_risk = sum(1 for item in results if item["risk"] == "Low")

    print("\nSecurity Audit Summary")
    print("=" * 60)
    print(f"Profiles scanned : {len(results)}")
    print(f"High risk        : {high_risk}")
    print(f"Medium risk      : {medium_risk}")
    print(f"Low risk         : {low_risk}")
    print("=" * 60)

    for result in results:
        print_audit_result(result)


def system_info():
    print("\nSystem Information")
    print("=" * 60)
    print(f"Hostname : {socket.gethostname()}")
    print(f"User     : {getpass.getuser()}")
    print(f"OS       : {platform.system()} {platform.release()}")
    print(f"Version  : {platform.version()}")
    print(f"Python   : {platform.python_version()}")
    print(f"Exports  : {EXPORT_DIR}")
    print(f"Logs     : {LOG_DIR}")
    print("=" * 60)


def menu():
    while True:
        clear()
        banner()
        menu_banner()

        choice = input("\nSelect option: ").strip()

        clear()
        banner()

        if choice == "1":
            list_profiles()
        elif choice == "2":
            view_profile()
        elif choice == "3":
            search_profiles()
        elif choice == "4":
            scan_networks()
        elif choice == "5":
            current_connection()
        elif choice == "6":
            compare_saved_vs_nearby()
        elif choice == "7":
            security_audit()
        elif choice == "8":
            system_info()
        elif choice == "9":
            export_saved_profiles_menu()
        elif choice == "10":
            export_scan_results_menu()
        elif choice == "11":
            export_full_report()
        elif choice == "12":
            copy_password()
        elif choice == "13":
            connect_to_profile()
        elif choice == "14":
            disconnect_wifi()
        elif choice == "15":
            delete_profile()
        elif choice == "16":
            print("Exiting.")
            break
        else:
            print("Invalid option.")

        input("\nPress Enter to continue...")


def main():
    if not is_windows():
        print("This tool only works on Windows because it uses netsh.")
        sys.exit(1)

    logging.info("Application started")
    menu()


if __name__ == "__main__":
    main()
