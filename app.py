import streamlit as st
import pandas as pd
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
import logging
import ipaddress

# Import your existing functions (assumed to be in dns_connectivity_checker.py)
from dns_connectivity_checker import (
    test_dns_server, REQUESTS_AVAILABLE, check_dns, check_tcp_connect, check_http_get
)

st.set_page_config(page_title="DNS Connectivity Checker", layout="wide")
st.title("🌐 DNS Connectivity Checker")

# Helper to expand CIDR ranges (generator)
def expand_cidr(cidr):
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        for ip in network.hosts():
            yield str(ip)
    except Exception as e:
        st.error(f"Invalid CIDR '{cidr}': {e}")
        return

def parse_dns_input(text):
    """
    Parse multi-line text (from file or paste) and yield individual DNS server entries.
    Handles CIDR ranges by expanding them.
    """
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if '/' in line:
            # Try to parse as CIDR
            try:
                ipaddress.ip_network(line, strict=False)
                # If valid, expand
                yield from expand_cidr(line)
                continue
            except ValueError:
                pass  # Not a CIDR, treat as normal string
        yield line

# Sidebar
with st.sidebar:
    st.header("Configuration")
    
    # DNS servers input
    dns_input_method = st.radio("DNS Servers", ["Upload file", "Paste list"])
    dns_servers = []
    dns_input_text = ""
    if dns_input_method == "Upload file":
        dns_file = st.file_uploader("Upload DNS servers (one per line: IP, DoH URL, or CIDR)", type=["txt"])
        if dns_file:
            dns_input_text = dns_file.getvalue().decode("utf-8")
    else:
        dns_input_text = st.text_area("Paste DNS servers (one per line: IP, DoH URL, or CIDR)", height=150)
    
    if dns_input_text:
        # Parse and expand
        dns_servers = list(parse_dns_input(dns_input_text))
        # Warn if large range
        if len(dns_servers) > 256:
            st.warning(f"⚠️ Large number of DNS servers ({len(dns_servers)}). This may take a while.")
    
    # Domains input
    domain_input_method = st.radio("Domains", ["Upload file", "Paste list"])
    domains = []
    if domain_input_method == "Upload file":
        domain_file = st.file_uploader("Upload domains (one per line)", type=["txt"])
        if domain_file:
            content = domain_file.getvalue().decode("utf-8")
            domains = [line.strip() for line in content.splitlines() if line.strip()]
    else:
        domain_text = st.text_area("Paste domains (one per line)")
        if domain_text:
            domains = [line.strip() for line in domain_text.splitlines() if line.strip()]
    
    # Test parameters
    mode = st.selectbox("Test mode", ["connect", "http", "dns"],
                        help="connect = TCP port check, http = HTTP GET, dns = resolution only")
    if mode == "http" and not REQUESTS_AVAILABLE:
        st.warning("Requests library not installed. Falling back to TCP connect.")
        mode = "connect"
    
    ports = st.multiselect("Ports to test", [80, 443, 8080, 8443], default=[80, 443])
    timeout = st.slider("Timeout (seconds)", 1, 10, 5)
    max_threads = st.slider("Parallel DNS servers", 1, 20, 10)
    
    # Verbose logging
    verbose = st.checkbox("Verbose logging (show debug logs)")
    
    run_button = st.button("🚀 Run Tests", type="primary")

# Main area
if run_button:
    if not dns_servers:
        st.error("Please provide at least one DNS server.")
    elif not domains:
        st.error("Please provide at least one domain.")
    else:
        # Set up logging capture
        log_capture = []
        if verbose:
            # Configure logging to also store messages in a list
            class ListHandler(logging.Handler):
                def emit(self, record):
                    log_capture.append(self.format(record))
            handler = ListHandler()
            handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s', datefmt='%H:%M:%S'))
            logging.getLogger().addHandler(handler)
            logging.getLogger().setLevel(logging.DEBUG)
        
        st.info(f"Testing {len(dns_servers)} DNS servers against {len(domains)} domains...")
        progress_bar = st.progress(0)
        status_text = st.empty()
        
        results = {}
        start_time = time.time()
        
        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            future_to_dns = {
                executor.submit(test_dns_server, dns, domains, mode, ports, timeout): dns
                for dns in dns_servers
            }
            completed = 0
            for future in as_completed(future_to_dns):
                dns = future_to_dns[future]
                try:
                    dns, res = future.result()
                    results[dns] = res
                except Exception as e:
                    results[dns] = {domain: (False, f"Error: {e}") for domain in domains}
                completed += 1
                progress_bar.progress(completed / len(dns_servers))
                status_text.text(f"Processed {completed}/{len(dns_servers)} DNS servers")
        
        elapsed = time.time() - start_time
        st.success(f"Tests completed in {elapsed:.2f} seconds")
        
        # Show logs if verbose
        if verbose and log_capture:
            with st.expander("📋 Debug Logs", expanded=True):
                st.code("\n".join(log_capture), language="text")
        
        # Prepare data for matrix with success summary
        data = []
        summary = {}
        for dns in dns_servers:
            row = {"DNS Server": dns}
            successes = 0
            for domain in domains:
                ok, details = results[dns][domain]
                # row[domain] = "✅ OK" if ok else "❌ FAIL"
                if ok == 0:
                    row[domain] = '❌ FAIL'
                elif ok == 1:
                    row[domain] = '✅ OK'
                elif ok == 2:
                    row[domain] = '⚠️ MALICIOUS'

                if ok == 1:
                    successes += 1
            row["Success Rate"] = f"{successes}/{len(domains)}"
            data.append(row)
            summary[dns] = successes
        
        df = pd.DataFrame(data)
        
        # Styling function
        def color_status(val):
            if "✅" in str(val):
                return "background-color: #c8e6c9; color: black;"
            elif "❌" in str(val):
                return "background-color: #ffcdd2; color: black;"
            elif "⚠️" in str(val):
                return "background-color: #edcdd2; color: black;"
            return ""
        
        # Apply styling to domain columns only
        domain_cols = [d for d in domains if d in df.columns]
        styled_df = df.style.map(color_status, subset=domain_cols)
        
        st.subheader("Results Matrix")
        st.dataframe(styled_df, use_container_width=True)
        
        # Detailed results
        st.subheader("Detailed Results")
        for dns in dns_servers:
            with st.expander(f"DNS: {dns}"):
                for domain in domains:
                    ok, details = results[dns][domain]
                    # icon = "✅" if ok else "❌"
                    if ok == 0:
                        icon = "❌"
                    elif ok == 1:
                        icon = "✅"
                    if ok == 2:
                        icon = "⚠️"
                    st.markdown(f"**{icon} {domain}**  \n{details}")
        
        # Export
        csv = df.to_csv(index=False).encode('utf-8')
        st.download_button(
            label="📥 Download Results as CSV",
            data=csv,
            file_name="dns_results.csv",
            mime="text/csv"
        )
        
        # Remove logging handler to avoid duplicate messages
        if verbose:
            logging.getLogger().removeHandler(handler)