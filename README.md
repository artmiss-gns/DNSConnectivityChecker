# DNS Connectivity Checker

I designed this in the time that the internet in Iran was fully down. It's vibe-coded to scan for working DNS servers against Iran's firewall. 

This tool allows you to test multiple DNS servers (including DoH and IP CIDR ranges) against a list of domains to verify connectivity, TCP port accessibility, and HTTP GET responses.

## Features
- **Streamlit Web UI**: User-friendly dashboard for managing tests and viewing results.
- **Parallel Testing**: Fast scanning using multi-threading.
- **Multiple Modes**: 
  - `dns`: Only check if DNS resolves.
  - `connect`: Test TCP port connectivity.
  - `http`: Test HTTP GET responses.
- **CIDR Expansion**: Provide an IP subnet (e.g., `192.168.1.0/24`) to test the entire range automatically.
- **Malicious DNS Detection**: Identifies if a DNS server suspiciously resolves a domain to its own IP address.

## Installation

1. Clone the repository.
2. Create and activate a virtual environment (optional but recommended):
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # On Windows use: .venv\Scripts\activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

### Web Interface

Run the Streamlit application:
```bash
streamlit run app.py
```

### Command Line Interface

You can also run the core checker script directly from the terminal:
```bash
python dns_connectivity_checker.py dns_servers.txt domains.txt
```
Use `python dns_connectivity_checker.py --help` to see all available CLI options.
