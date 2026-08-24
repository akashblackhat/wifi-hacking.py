#!/usr/bin/env python3
"""
WiFi / Network Pentest Toolkit  (hardened refactor of wifi-hacking.py)

A menu launcher around standard Linux security tools (aircrack-ng suite,
reaver, nmap, hydra, sqlmap, etc.).

AUTHORIZED USE ONLY. Only run against networks and systems you own or have
explicit written permission to test. You are responsible for how you use it.
"""

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import Callable, List, Optional

# --------------------------------------------------------------------------- #
# Helpers: validation
# --------------------------------------------------------------------------- #

BSSID_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,15}$")
CHARSET_RE = re.compile(r"^[A-Za-z0-9]+$")


def ask(prompt: str, validator: Optional[Callable[[str], bool]] = None,
        error: str = "Invalid value.") -> str:
    """Prompt until the user gives a value that passes `validator`."""
    while True:
        value = input(prompt).strip()
        if not value:
            print("  ! Value cannot be empty.")
            continue
        if validator and not validator(value):
            print(f"  ! {error}")
            continue
        return value


def ask_int(prompt: str, lo: int, hi: int) -> int:
    while True:
        raw = input(prompt).strip()
        if raw.isdigit() and lo <= int(raw) <= hi:
            return int(raw)
        print(f"  ! Enter a number between {lo} and {hi}.")


def ask_existing_path(prompt: str) -> str:
    while True:
        p = os.path.expanduser(input(prompt).strip())
        if p and os.path.exists(p):
            return p
        print("  ! File not found, try again.")


def is_bssid(v: str) -> bool:
    return bool(BSSID_RE.match(v))


def is_iface(v: str) -> bool:
    return bool(IFACE_RE.match(v))


# --------------------------------------------------------------------------- #
# Helpers: running external tools safely
# --------------------------------------------------------------------------- #

def run(cmd: List[str], *, needs: Optional[str] = None) -> None:
    """
    Run a command given as an argument LIST (never a shell string), so user
    input is passed as data, not interpreted by a shell.
    """
    tool = needs or cmd[0]
    if shutil.which(tool) is None:
        print(f"  ! '{tool}' is not installed or not in PATH. "
              f"Use the 'Install tools' menu option or install it manually.")
        return
    print(f"  > {' '.join(cmd)}\n")
    try:
        subprocess.run(cmd, check=False)
    except KeyboardInterrupt:
        print("\n  (interrupted, returning to menu)")
    except Exception as exc:  # noqa: BLE001 - surface any launch error cleanly
        print(f"  ! Failed to run {tool}: {exc}")


def run_shell(pipeline: str, *, needs: str) -> None:
    """
    Escape hatch for the few actions that genuinely need a shell pipeline.
    Only call this with a FIXED template plus values already validated by the
    regexes above (no free-form strings reach the shell).
    """
    if shutil.which(needs) is None:
        print(f"  ! '{needs}' is not installed or not in PATH.")
        return
    print(f"  > {pipeline}\n")
    try:
        subprocess.run(pipeline, shell=True, check=False)
    except KeyboardInterrupt:
        print("\n  (interrupted, returning to menu)")


# --------------------------------------------------------------------------- #
# Actions
# --------------------------------------------------------------------------- #

def start_monitor_mode() -> None:
    iface = ask("Interface: ", is_iface, "Bad interface name.")
    run(["airmon-ng", "check", "kill"])
    run(["airmon-ng", "start", iface])


def stop_monitor_mode() -> None:
    iface = ask("Interface (monitor): ", is_iface, "Bad interface name.")
    run(["airmon-ng", "stop", iface])
    run(["systemctl", "restart", "NetworkManager"], needs="systemctl")


def scan_networks() -> None:
    iface = ask("Monitor interface: ", is_iface, "Bad interface name.")
    run(["airodump-ng", iface])


def capture_handshake() -> None:
    iface = ask("Monitor interface: ", is_iface, "Bad interface name.")
    bssid = ask("Target BSSID (aa:bb:cc:dd:ee:ff): ", is_bssid, "Bad BSSID.")
    channel = ask_int("Channel: ", 1, 196)
    out = ask("Output capture prefix (e.g. /tmp/cap): ").replace(" ", "_")
    print("  Starting capture. In a SEPARATE terminal you can run a deauth, e.g.:")
    print(f"    aireplay-ng -0 5 -a {bssid} {iface}")
    run(["airodump-ng", iface, "--bssid", bssid, "-c", str(channel), "-w", out])


def crack_rockyou() -> None:
    hs = ask_existing_path("Handshake .cap path: ")
    wl = "/usr/share/wordlists/rockyou.txt"
    if not os.path.exists(wl):
        print(f"  ! {wl} not found (often gzipped as rockyou.txt.gz — gunzip it first).")
        return
    run(["aircrack-ng", hs, "-w", wl])


def crack_custom_wordlist() -> None:
    hs = ask_existing_path("Handshake .cap path: ")
    wl = ask_existing_path("Wordlist path: ")
    run(["aircrack-ng", hs, "-w", wl])


def crack_no_wordlist() -> None:
    hs = ask_existing_path("Handshake .cap path: ")
    essid = ask("ESSID: ")
    run(["aircrack-ng", hs, "-e", essid])


def make_wordlist() -> None:
    lo = ask_int("Min length: ", 1, 64)
    hi = ask_int("Max length: ", lo, 64)
    chars = ask("Character set (letters/digits only): ", lambda v: bool(CHARSET_RE.match(v)))
    out = ask("Output path: ")
    run(["crunch", str(lo), str(hi), chars, "-o", out])


def wps_attack() -> None:
    iface = ask("Monitor interface: ", is_iface, "Bad interface name.")
    bssid = ask("Target BSSID: ", is_bssid, "Bad BSSID.")
    run(["reaver", "-i", iface, "-b", bssid, "-vv"])


def nmap_scan() -> None:
    target = ask("Target IP / CIDR: ")
    run(["nmap", "-sn", target])


def hydra_ssh() -> None:
    target = ask("Target IP: ")
    user = ask("Username: ")
    pw = ask_existing_path("Password list path: ")
    run(["hydra", "-l", user, "-P", pw, target, "ssh"])


def wifiphisher_attack() -> None:
    iface = ask("Interface: ", is_iface, "Bad interface name.")
    run(["wifiphisher", "-i", iface])


def nikto_scan() -> None:
    url = ask("Target URL/host: ")
    run(["nikto", "-h", url])


def netcat_listen() -> None:
    port = ask_int("Port to listen on: ", 1, 65535)
    run(["nc", "-lvnp", str(port)], needs="nc")


def gobuster_dirs() -> None:
    url = ask("Target URL (http://...): ")
    wl = "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"
    if not os.path.exists(wl):
        wl = ask_existing_path("Wordlist path: ")
    run(["gobuster", "dir", "-u", url, "-w", wl])


def sqlmap_scan() -> None:
    url = ask("Target URL (with a parameter): ")
    run(["sqlmap", "-u", url, "--batch"])


def metasploit_exploit() -> None:
    module = ask("Metasploit module (e.g. exploit/...): ",
                 lambda v: bool(re.match(r"^[A-Za-z0-9_/]+$", v)),
                 "Only letters, digits, '_' and '/' allowed.")
    # module is regex-restricted, so this fixed-template shell call is safe.
    run_shell(f"msfconsole -q -x 'use {module}; show options'", needs="msfconsole")


PACKAGES = [
    "aircrack-ng", "crunch", "xterm", "wordlists", "reaver", "pixiewps",
    "bully", "wifite", "nmap", "metasploit-framework", "hydra",
    "wifiphisher", "nikto", "netcat-traditional", "gobuster", "ncat", "sqlmap",
]


def install_tools() -> None:
    if shutil.which("apt-get"):
        mgr = ["apt-get", "install", "-y"]
    elif shutil.which("pacman"):
        mgr = ["pacman", "-S", "--noconfirm"]
    elif shutil.which("pkg"):
        mgr = ["pkg", "install", "-y"]
    else:
        print("  ! No supported package manager (apt-get/pacman/pkg) found.")
        return
    for pkg in PACKAGES:
        print(f"Installing {pkg} ...")
        subprocess.run(mgr + [pkg], check=False)


# --------------------------------------------------------------------------- #
# Menu
# --------------------------------------------------------------------------- #

@dataclass
class Item:
    label: str
    action: Callable[[], None]


MENU: List[Item] = [
    Item("Start monitor mode",                 start_monitor_mode),
    Item("Stop monitor mode",                  stop_monitor_mode),
    Item("Scan networks",                      scan_networks),
    Item("Capture handshake",                  capture_handshake),
    Item("Install tools",                      install_tools),
    Item("Crack handshake (rockyou.txt)",      crack_rockyou),
    Item("Crack handshake (custom wordlist)",  crack_custom_wordlist),
    Item("Crack handshake (no wordlist)",      crack_no_wordlist),
    Item("Create wordlist (crunch)",           make_wordlist),
    Item("WPS attack (reaver)",                wps_attack),
    Item("Nmap host scan",                     nmap_scan),
    Item("Metasploit module",                  metasploit_exploit),
    Item("Hydra SSH brute-force",              hydra_ssh),
    Item("Wifiphisher",                        wifiphisher_attack),
    Item("Nikto web scan",                     nikto_scan),
    Item("Netcat listener",                    netcat_listen),
    Item("Gobuster directory brute-force",     gobuster_dirs),
    Item("SQLMap injection test",              sqlmap_scan),
]

BANNER = r"""
  WiFi / Network Pentest Toolkit
  --------------------------------------------------------------
  AUTHORIZED USE ONLY - test only what you own or may legally test.
"""


def preflight() -> None:
    if os.geteuid() != 0:
        print("  ! Not running as root. Most actions (monitor mode, capture, "
              "installs) need sudo/root and will fail otherwise.\n")


def main() -> None:
    preflight()
    while True:
        print(BANNER)
        for i, item in enumerate(MENU, start=1):
            print(f"   {i:>2}) {item.label}")
        print("    0) Exit")
        choice = input("\n  Enter choice: ").strip()

        if choice == "0":
            print("  Bye.")
            return
        if not choice.isdigit() or not (1 <= int(choice) <= len(MENU)):
            print("  ! Invalid choice.\n")
            continue
        try:
            MENU[int(choice) - 1].action()
        except KeyboardInterrupt:
            print("\n  (cancelled)")
        except Exception as exc:  # noqa: BLE001 - never let one action crash the menu
            print(f"  ! Error: {exc}")
        input("\n  [Enter] to return to menu...")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nInterrupted.")
