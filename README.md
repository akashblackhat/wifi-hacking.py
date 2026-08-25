# wifi-hacking

A menu-driven launcher around standard Linux security tools (the aircrack-ng
suite, reaver, nmap, hydra, sqlmap, and friends) for **authorized** WiFi and
network penetration testing.

> This is a hardened rewrite of the original script. It runs every tool through
> `subprocess` with argument lists (not shell strings), validates all input,
> and checks that each tool is installed before calling it.

## Features

```
 1) Start monitor mode                 10) WPS attack (reaver)
 2) Stop monitor mode                  11) Nmap host scan
 3) Scan networks                      12) Run Metasploit module
 4) Capture handshake                  13) Hydra SSH brute-force
 5) Install tools                      14) Wifiphisher
 6) Crack handshake (rockyou.txt)      15) Nikto web scan
 7) Crack handshake (custom wordlist)  16) Netcat listener
 8) Crack handshake (no wordlist)      17) Gobuster directory brute-force
 9) Create wordlist (crunch)           18) SQLMap injection test
                                        0) Exit
```

## Friendly edition — what makes it easy to use

- **Status dashboard** at the top: whether you're root, which wireless
  interfaces were detected, and how many tools are ready.
- **Auto-lists nearby WiFi** — Capture/WPS scan for networks (nmcli -> iw -> airodump) and show a numbered list (ESSID, channel, encryption, BSSID); you just pick one and the BSSID + channel are filled in automatically. Falls back to manual entry if scanning isn't available.
- **Interface picker** — it auto-detects your interfaces and you pick one from
  a numbered list (wireless ones are flagged); no need to remember `wlan1`.
- **Grouped, colored menu** (WiFi / Cracking / Network & web / Setup).
- **Inline hints** (e.g. the deauth command to grab a handshake) and a
  one-shot installer that picks the right package manager.
- Colors auto-disable when output isn't a terminal or `NO_COLOR` is set.

## What's different from the original

- **No shell injection.** Tools are run with `subprocess.run([...])` argument
  lists, so user input is passed as data and never interpreted by a shell.
- **Input validation.** BSSIDs must match `aa:bb:cc:dd:ee:ff`, interface names
  are charset-limited, channels/ports are range-checked, and file paths must
  exist before a tool is launched.
- **Dependency checks.** Each action verifies its tool is installed (`which`)
  and prints a clear message instead of crashing.
- **Resilient menu.** A failing action returns to the menu; `Ctrl-C` is handled
  cleanly. Root is checked at startup.
- **Distro-aware installer** (`apt-get` / `pacman` / `pkg`).

## Requirements

- Linux (Kali, Parrot, BlackArch, Ubuntu, or rooted Termux)
- Python 3.7+
- Root privileges for monitor mode, capture, and installs
- A wireless adapter that supports monitor mode (for the WiFi features)

## Installation

### Kali / Ubuntu / Parrot OS

```bash
sudo apt-get update && sudo apt-get install -y git python3
git clone https://github.com/akashblackhat/wifi-hacking.py.git
cd wifi-hacking.py
sudo python3 wifi-hacking.py
```

### Rooted Termux

```bash
pkg update && pkg install -y git python
git clone https://github.com/akashblackhat/wifi-hacking.py.git
cd wifi-hacking.py
python3 wifi-hacking.py
```

Use menu option **5 (Install tools)** to install the underlying utilities, or
install them yourself with your package manager.

## Legal / Disclaimer

**For authorized penetration testing, security research, and education only.**
Only use this against networks and systems you own or have explicit written
permission to test. Unauthorized access to computer networks is illegal in most
jurisdictions. The authors are not responsible for misuse or for any damage
caused by this tool. By using it, you accept full responsibility for your
actions.

Pull requests welcome.
