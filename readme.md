```markdown
# NetSpecter 🕵️‍♂️

**NetSpecter** is a lightweight, automated network auditing and security research tool designed **specifically for macOS**. It combines local network discovery, ARP cache poisoning (MITM), and live traffic sniffing into a single, seamless execution.



##  macOS Exclusive Features
This tool is optimized for the macOS environment and Apple hardware:
* **Native Forwarding:** Uses `sysctl -w net.inet.ip.forwarding` to manage packet routing via the Darwin kernel.
* **Interface Optimized:** Pre-configured for `en0` (Standard Mac Wi-Fi/Ethernet).
* **Automated Cleanup:** Ensures system-level network flags are returned to default on exit.

## 🚀 Core Capabilities
- **Auto-Discovery:** Scans the local network using `nmap` to find all live targets without manual IP entry.
- **Multi-Target Spoofing:** Simultaneously intercepts traffic from all active devices on the subnet.
- **Protocol Sniffing:**
    - **DNS:** Real-time visibility into domain name resolutions.
    - **HTTP:** Captures unencrypted hostnames and User-Agent strings to identify device types.
- **Self-Healing:** Automatically restores original ARP tables for all targets and disables IP forwarding upon termination (`Ctrl+C`).

## 📋 Prerequisites

### 1. System Requirements
- **OS:** macOS (Tested on Intel and Apple Silicon)
- **Permissions:** Root/Sudo access is required to manipulate raw sockets and kernel parameters.

### 2. Dependencies
Ensure you have **Homebrew** installed, then run the following:

```bash
# Install Nmap binary (required for the scanner)
brew install nmap

# Install Python libraries
pip3 install -r requirements.txt

```

##🛠 Installation & Setup1. **Clone the project:**
```bash
git clone [https://github.com/YOUR_USERNAME/NetSpecter.git](https://github.com/YOUR_USERNAME/NetSpecter.git)
cd NetSpecter

```


2. **Run the tool:**
```bash
sudo python3 src/main.py

```


3. **Monitor Logs:**
The tool outputs to the terminal and simultaneously writes to `logs/network_audit.log`. To watch the log in a dedicated window:
```bash
tail -f logs/network_audit.log

```



##📂 Project Structure```text
NetSpecter/
├── src/
│   └── main.py       # Unified logic (Discovery + Spoofing + Sniffer)
├── logs/             # Session logs (Automatically ignored by .gitignore)
├── data/             # Captured network data/JSON results
├── requirements.txt  # Python package list
├── LICENSE           # MIT License
└── README.md         # Documentation

```

##⚠️ Legal & Ethical Warning**This tool is for educational and authorized security testing purposes only.** * Do not run this tool on networks you do not own or have explicit, written permission to audit.

* Unauthorized interception of data may violate local and international privacy laws.
* The developer assumes no liability for misuse, network instability, or legal consequences resulting from this program.

##📄 LicenseDistributed under the MIT License. See the `LICENSE` file for full details.
