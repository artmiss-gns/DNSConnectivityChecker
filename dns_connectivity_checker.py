#!/usr/bin/env python3
"""
DNS + Website Connectivity Checker (with inline CIDR expansion)
Supports plain DNS (IPs), DoH (URLs), and CIDR ranges directly in the DNS file.
"""

import dns.resolver
import dns.message
import dns.query
import dns.rdatatype
import socket
import argparse
import sys
import logging
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from typing import List, Tuple

# Optional: for HTTP GET tests
try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

def setup_logging(verbose=False):
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%H:%M:%S'
    )

def expand_cidr(cidr):
    """
    Generator that yields individual IP addresses from a CIDR range.
    Excludes network and broadcast addresses.
    """
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        # hosts() already excludes network and broadcast
        for ip in network.hosts():
            yield str(ip)
    except Exception as e:
        logging.error(f"Invalid CIDR '{cidr}': {e}")
        # yield nothing, but we could also raise

def read_dns_servers(file_path):
    """
    Read DNS servers from a file. Each line can be:
      - IP address (e.g., 8.8.8.8)
      - DoH URL (e.g., https://dns.google/dns-query)
      - CIDR range (e.g., 192.168.1.0/28)
    Returns a generator that yields individual server entries (IPs or URLs).
    """
    try:
        with open(file_path, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                # Check if it looks like a CIDR range (contains '/')
                if '/' in line:
                    # Try to parse as CIDR; if successful, expand
                    try:
                        # Quick validation: see if it's a valid network
                        ipaddress.ip_network(line, strict=False)
                        # If valid, yield each IP from the range
                        yield from expand_cidr(line)
                        continue
                    except ValueError:
                        # Not a valid CIDR, treat as normal string (maybe a URL with path?)
                        pass
                # Not a CIDR, yield as is
                yield line
    except Exception as e:
        logging.error(f"Error reading {file_path}: {e}")
        sys.exit(1)

def check_dns(dns_server, domain, timeout=5):
    """Resolve domain using the specified DNS server (IP or DoH URL)."""
    logging.debug(f"DNS lookup: {domain} via {dns_server}")
    
    if dns_server.startswith(('http://', 'https://')):
        # DNS-over-HTTPS
        if not REQUESTS_AVAILABLE:
            return False, "DoH requires 'requests' library"
        try:
            q = dns.message.make_query(domain, dns.rdatatype.A)
            logging.debug(f"Sending DoH query to {dns_server}")
            response = dns.query.https(q, dns_server, timeout=timeout)
            ips = []
            for answer in response.answer:
                for item in answer.items:
                    if item.rdtype == dns.rdatatype.A:
                        ips.append(str(item))
            if ips:
                logging.debug(f"DNS success: {domain} -> {', '.join(ips)}")
                return True, ips
            else:
                return False, "No A records in response"
        except Exception as e:
            logging.debug(f"DNS failure for {domain}: {e}")
            return False, f"DoH query failed: {e}"
    else:
        # Plain DNS (IP address)
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [dns_server]
        resolver.timeout = timeout
        resolver.lifetime = timeout
        try:
            answers = resolver.resolve(domain, 'A')
            ips = [str(r) for r in answers]
            logging.debug(f"DNS success: {domain} -> {', '.join(ips)}")
            return True, ips
        except Exception as e:
            logging.debug(f"DNS failure for {domain}: {e}")
            return False, str(e)

def check_tcp_connect(ip, port, timeout=5):
    """Test TCP connection to ip:port."""
    logging.debug(f"TCP connect to {ip}:{port}")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port)) == 0
            logging.debug(f"TCP connect to {ip}:{port} {'OK' if result else 'FAIL'}")
            return result
    except Exception as e:
        logging.debug(f"TCP connect to {ip}:{port} exception: {e}")
        return False

def check_http_get(ip, port, domain, timeout=5):
    """Attempt HTTP GET to ip:port with Host header."""
    scheme = 'https' if port == 443 else 'http'
    logging.debug(f"HTTP GET to {ip}:{port} for {domain}")
    try:
        session = requests.Session()
        req = requests.Request('GET', f"{scheme}://{domain}", headers={'Host': domain})
        prepped = session.prepare_request(req)
        prepped.url = f"{scheme}://{ip}:{port}"
        response = session.send(prepped, timeout=timeout, allow_redirects=False)
        logging.debug(f"HTTP GET returned {response.status_code}")
        return True
    except Exception as e:
        logging.debug(f"HTTP GET failed: {e}")
        return False

def test_dns_server(dns_server, domains, test_mode='connect', ports=None, timeout=5) -> Tuple[int, dict]:
    """
        Test a single DNS server against all domains.
        The Results Dict contains 2 items:
            - Flag -> can be 0, 1, or 2
                0 -> failed connection
                1 -> successful connection
                2 -> malicious connection ( the DNS returns its own ip!)
            - Details
    """
    results = {}
    logging.info(f"Testing DNS server: {dns_server}")
    for domain in domains:
        ok, info = check_dns(dns_server, domain, timeout)
        if not ok:
            results[domain] = (0, f"DNS failed: {info}")
            continue

        ips = info
        if test_mode == 'dns':
            results[domain] = (1, f"Resolved IPs: {', '.join(ips)}")
            continue

        success = False
        malicious = False
        details = []
        for ip in ips:
            if ip == dns_server:
                # ! Malicious or compromised DNS !?
                logging.info(f"\n\n{'#'*25}MALICIOUS! -> DNS-Server({dns_server}) is the same as the resolved IP({ip}){'#'*25}\n\n")
                malicious = True
                details.append(f"Malicious or compromised DNS -> DNS-Server:{dns_server}, Resolved-IP:{ip}")
                continue
            for port in ports:
                if test_mode == 'connect':
                    conn_ok = check_tcp_connect(ip, port, timeout)
                    details.append(f"{ip}:{port} TCP {'OK' if conn_ok else 'FAIL'}")
                    if conn_ok:
                        success = True
                elif test_mode == 'http' and REQUESTS_AVAILABLE:
                    http_ok = check_http_get(ip, port, domain, timeout)
                    details.append(f"{ip}:{port} HTTP {'OK' if http_ok else 'FAIL'}")
                    if http_ok:
                        success = True
                else:
                    conn_ok = check_tcp_connect(ip, port, timeout)
                    details.append(f"{ip}:{port} TCP {'OK' if conn_ok else 'FAIL'}")
                    if conn_ok:
                        success = True
        if malicious:
            results[domain] = (2, f"Malicious or compromised DNS: " + "; ".join(details))
        elif not success:
            results[domain] = (0, f"DNS OK but no connectivity: " + "; ".join(details))
        else:
            results[domain] = (1, "; ".join(details))
    return dns_server, results

def main():
    parser = argparse.ArgumentParser(description="Check DNS servers and website connectivity.")
    parser.add_argument('dns_file', help='File with DNS servers (one per line: IP, DoH URL, or CIDR range)')
    parser.add_argument('domain_file', help='File with domain names (one per line)')
    parser.add_argument('-m', '--mode', choices=['dns', 'connect', 'http'], default='connect',
                        help="Test mode: 'dns' (only resolution), 'connect' (TCP connect), 'http' (HTTP GET). Default: connect")
    parser.add_argument('-p', '--ports', type=int, nargs='+', default=[80, 443],
                        help='Ports to test for connectivity (default: 80 443)')
    parser.add_argument('-t', '--timeout', type=int, default=5,
                        help='Timeout in seconds for DNS and connect (default: 5)')
    parser.add_argument('-o', '--output', help='Optional CSV output file')
    parser.add_argument('--threads', type=int, default=10,
                        help='Number of parallel DNS server tests (default: 10)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Enable verbose debug logging')
    args = parser.parse_args()

    setup_logging(args.verbose)

    if args.mode == 'http' and not REQUESTS_AVAILABLE:
        logging.warning("'requests' library not installed. Falling back to TCP connect mode.")
        args.mode = 'connect'

    # Read DNS servers (expands CIDR ranges on the fly)
    dns_servers = list(read_dns_servers(args.dns_file))
    if not dns_servers:
        logging.error("No DNS servers provided.")
        sys.exit(1)

    domains = read_list(args.domain_file)  # simple list for domains
    if not domains:
        logging.error("No domains provided.")
        sys.exit(1)

    logging.info(f"Testing {len(dns_servers)} DNS servers against {len(domains)} domains...")
    logging.info(f"Mode: {args.mode.upper()}")
    if args.mode != 'dns':
        logging.info(f"Testing ports: {args.ports}")

    # Run tests in parallel
    results = {}
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        future_to_dns = {
            executor.submit(test_dns_server, dns, domains, args.mode, args.ports, args.timeout): dns
            for dns in dns_servers
        }
        completed = 0
        for future in as_completed(future_to_dns):
            dns = future_to_dns[future]
            try:
                dns, res = future.result()
                results[dns] = res
            except Exception as e:
                logging.error(f"Error testing {dns}: {e}")
                results[dns] = {domain: (False, f"Exception: {e}") for domain in domains}
            completed += 1
            logging.debug(f"Completed {completed}/{len(dns_servers)} DNS servers")

    # Print matrix with summary column
    print("\n" + "=" * 80)
    print("RESULTS (SUCCESS = DNS resolved + connectivity OK)")
    print("=" * 80)

    # Prepare summary for each DNS
    summary = {}
    for dns in dns_servers:
        successes = sum(1 for d in domains if results[dns][d][0]==1)
        summary[dns] = f"{successes}/{len(domains)}"

    # Determine column widths
    max_dns_len = max(len(dns) for dns in dns_servers)
    max_domain_len = max(len(dom) for dom in domains)
    summary_len = max(len(summary[dns]) for dns in dns_servers)
    col_width = max(max_domain_len, 6) + 2

    # Header
    header = (f"{'DNS Server':<{max_dns_len}} | " +
              " | ".join(f"{dom:<{col_width}}" for dom in domains) +
              f" | {'Success':<{summary_len}}")
    print(header)
    print("-" * len(header))

    # Rows
    for dns in dns_servers:
        row = f"{dns:<{max_dns_len}} | "
        for dom in domains:
            ok, details = results[dns][dom]
            # status = "OK" if ok else "FAIL"
            if ok == 0:
                status = 'FAIL'
            elif ok == 1:
                status = 'OK'
            elif ok == 2:
                status = "MALICIOUS"

            row += f"{status:<{col_width}} | "
        row += f"{summary[dns]:<{summary_len}}"
        print(row)

    # Optional detailed output
    print("\n" + "=" * 80)
    print("DETAILS")
    for dns in dns_servers:
        print(f"\nDNS Server: {dns}")
        for dom in domains:
            ok, details = results[dns][dom]
            # print(f"  {dom}: {'OK' if ok else 'FAIL'} -> {details}")
            if ok == 0:
                print(f"  {dom}: FAIL -> {details}")
            elif ok == 1:
                print(f"  {dom}: OK -> {details}")
            elif ok == 2:
                print(f"  {dom}: MALICIOUS -> {details}")

    # Optional CSV output
    if args.output:
        with open(args.output, 'w', newline='') as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(['DNS Server'] + domains + ['Success Rate'])
            for dns in dns_servers:
                row = [dns]
                for dom in domains:
                    ok, _ = results[dns][dom]
                    # row.append("OK" if ok else "FAIL")
                    if ok == 0:
                        row.append("FAIL")
                    elif ok == 1:
                        row.append("OK")
                    elif ok == 2:
                        row.append("MALICIOUS")
                row.append(summary[dns])
                writer.writerow(row)
        logging.info(f"CSV saved to {args.output}")

def read_list(file_path):
    """Helper to read a simple list file (domains)."""
    try:
        with open(file_path, 'r') as f:
            return [line.strip() for line in f if line.strip()]
    except Exception as e:
        logging.error(f"Error reading {file_path}: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()