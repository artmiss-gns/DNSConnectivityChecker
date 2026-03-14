#!/usr/bin/env python3
"""
DNS + Website Connectivity Checker (with DoH support)
Tests whether target websites are reachable when using specific DNS servers.
Supports both plain DNS (IP addresses) and DNS-over-HTTPS (URLs).
"""

import dns.resolver
import dns.message
import dns.query
import dns.rdatatype
import socket
import argparse
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv

# Optional: for HTTP GET tests
try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

def read_list(file_path):
    """Read a file, return non-empty lines stripped of whitespace."""
    try:
        with open(file_path, 'r') as f:
            return [line.strip() for line in f if line.strip()]
    except Exception as e:
        print(f"Error reading {file_path}: {e}", file=sys.stderr)
        sys.exit(1)

def check_dns(dns_server, domain, timeout=5):
    """
    Resolve domain using the specified DNS server.
    dns_server can be:
      - IP address string (plain DNS)
      - URL starting with http:// or https:// (DNS-over-HTTPS)
    Returns (success, ips or error).
    """
    # Determine if it's a DoH URL
    if dns_server.startswith(('http://', 'https://')):
        # DNS-over-HTTPS
        if not REQUESTS_AVAILABLE:
            return False, "DoH requires 'requests' library (pip install requests)"
        try:
            # Create a DNS query for A records
            q = dns.message.make_query(domain, dns.rdatatype.A)
            # Send via HTTPS POST
            response = dns.query.https(q, dns_server, timeout=timeout)
            # Extract IP addresses from answer
            ips = []
            for answer in response.answer:
                for item in answer.items:
                    if item.rdtype == dns.rdatatype.A:
                        ips.append(str(item))
            if ips:
                return True, ips
            else:
                return False, "No A records in response"
        except Exception as e:
            return False, f"DoH query failed: {e}"
    else:
        # Plain DNS
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [dns_server]
        resolver.timeout = timeout
        resolver.lifetime = timeout
        try:
            answers = resolver.resolve(domain, 'A')
            ips = [str(r) for r in answers]
            return True, ips
        except Exception as e:
            return False, str(e)

def check_tcp_connect(ip, port, timeout=5):
    """Test TCP connection to ip:port, return True if successful."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip, port)) == 0
    except Exception:
        return False

def check_http_get(ip, port, domain, timeout=5):
    """
    Attempt HTTP GET to ip:port with Host header = domain.
    Returns True if status code < 400 or connection works.
    """
    scheme = 'https' if port == 443 else 'http'
    url = f"{scheme}://{domain}"  # use domain for Host header, but IP for connection
    try:
        # We need to force requests to use the IP and set the Host header
        session = requests.Session()
        # Prepare a request that connects to the IP but sends the domain in Host
        req = requests.Request('GET', url, headers={'Host': domain})
        prepped = session.prepare_request(req)
        # Modify the URL to use IP
        prepped.url = f"{scheme}://{ip}:{port}"
        response = session.send(prepped, timeout=timeout, allow_redirects=False)
        # Consider any response (even 404) as successful connection
        return True
    except Exception:
        return False

def test_dns_server(dns_server, domains, test_mode='connect', ports=None, timeout=5):
    """
    Test a single DNS server against all domains.
    test_mode: 'dns' (only resolution), 'connect' (TCP connect), 'http' (HTTP GET)
    ports: list of ports to test (e.g., [80, 443])
    Returns (dns_server, {domain: (success, details)})
    """
    results = {}
    for domain in domains:
        ok, info = check_dns(dns_server, domain, timeout)
        if not ok:
            results[domain] = (False, f"DNS failed: {info}")
            continue

        ips = info  # list of IPs
        if test_mode == 'dns':
            # Only DNS resolution matters
            results[domain] = (True, f"Resolved IPs: {', '.join(ips)}")
            continue

        # Connectivity tests
        success = False
        details = []
        for ip in ips:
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
                    # fallback to TCP connect if requests not available
                    conn_ok = check_tcp_connect(ip, port, timeout)
                    details.append(f"{ip}:{port} TCP {'OK' if conn_ok else 'FAIL'}")
                    if conn_ok:
                        success = True
        if not success:
            # Even if no IP:port worked, we still have DNS resolution
            results[domain] = (False, f"DNS OK but no connectivity: " + "; ".join(details))
        else:
            results[domain] = (True, "; ".join(details))
    return dns_server, results

def main():
    parser = argparse.ArgumentParser(description="Check DNS servers and website connectivity (supports DoH).")
    parser.add_argument('dns_file', help='File with DNS server IPs or DoH URLs (one per line)')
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
    args = parser.parse_args()

    if args.mode == 'http' and not REQUESTS_AVAILABLE:
        print("Warning: 'requests' library not installed. Falling back to TCP connect mode.", file=sys.stderr)
        args.mode = 'connect'

    dns_servers = read_list(args.dns_file)
    domains = read_list(args.domain_file)

    if not dns_servers:
        print("No DNS servers provided.", file=sys.stderr)
        sys.exit(1)
    if not domains:
        print("No domains provided.", file=sys.stderr)
        sys.exit(1)

    print(f"Testing {len(dns_servers)} DNS servers against {len(domains)} domains...")
    print(f"Mode: {args.mode.upper()}")
    if args.mode != 'dns':
        print(f"Testing ports: {args.ports}")

    # Run tests in parallel per DNS server
    results = {}
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        future_to_dns = {
            executor.submit(test_dns_server, dns, domains, args.mode, args.ports, args.timeout): dns
            for dns in dns_servers
        }
        for future in as_completed(future_to_dns):
            dns = future_to_dns[future]
            try:
                dns, res = future.result()
                results[dns] = res
            except Exception as e:
                print(f"Error testing {dns}: {e}", file=sys.stderr)
                results[dns] = {domain: (False, f"Exception: {e}") for domain in domains}

    # Print matrix
    print("\n" + "=" * 80)
    print("RESULTS (SUCCESS = DNS resolved + connectivity OK)")
    print("=" * 80)

    # Determine column widths
    max_dns_len = max(len(dns) for dns in dns_servers)
    max_domain_len = max(len(dom) for dom in domains)
    col_width = max(max_domain_len, 6) + 2

    # Header
    header = f"{'DNS Server':<{max_dns_len}} | " + " | ".join(f"{dom:<{col_width}}" for dom in domains)
    print(header)
    print("-" * len(header))

    # Rows
    for dns in dns_servers:
        row = f"{dns:<{max_dns_len}} | "
        for dom in domains:
            ok, details = results[dns][dom]
            status = "OK" if ok else "FAIL"
            row += f"{status:<{col_width}} | "
        print(row.rstrip(' |'))

    # Optional detailed output
    print("\n" + "=" * 80)
    print("DETAILS")
    for dns in dns_servers:
        print(f"\nDNS Server: {dns}")
        for dom in domains:
            ok, details = results[dns][dom]
            print(f"  {dom}: {'OK' if ok else 'FAIL'} -> {details}")

    # Optional CSV output (simple success/failure)
    if args.output:
        with open(args.output, 'w', newline='') as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(['DNS Server'] + domains)
            for dns in dns_servers:
                row = [dns]
                for dom in domains:
                    ok, _ = results[dns][dom]
                    row.append("OK" if ok else "FAIL")
                writer.writerow(row)
        print(f"\nCSV saved to {args.output}")

if __name__ == "__main__":
    main()