import streamlit as st
import pandas as pd
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
import logging
import io
import queue
import threading
from contextlib import redirect_stderr

# Import your existing functions
from dns_connectivity_checker import (
    test_dns_server, REQUESTS_AVAILABLE
)

# Set up page config
st.set_page_config(page_title="DNS Connectivity Checker", layout="wide")
st.title("🌐 DNS Connectivity Checker")

# Sidebar inputs
with st.sidebar:
    st.header("Configuration")
    
    # DNS servers input
    dns_input_method = st.radio("DNS Servers", ["Upload file", "Paste list"])
    dns_servers = []
    if dns_input_method == "Upload file":
        dns_file = st.file_uploader("Upload DNS servers (one per line)", type=["txt"])
        if dns_file:
            content = dns_file.getvalue().decode("utf-8")
            dns_servers = [line.strip() for line in content.splitlines() if line.strip()]
    else:
        dns_text = st.text_area("Paste DNS servers (one per line)")
        if dns_text:
            dns_servers = [line.strip() for line in dns_text.splitlines() if line.strip()]
    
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
    mode = st.selectbox("Test mode", ["connect", "http", "dns"])
    if mode == "http" and not REQUESTS_AVAILABLE:
        st.warning("Requests library not installed. Falling back to TCP connect.")
        mode = "connect"
    
    ports = st.multiselect("Ports to test", [80, 443, 8080, 8443], default=[80, 443])
    timeout = st.slider("Timeout (seconds)", 1, 10, 5)
    max_threads = st.slider("Parallel DNS servers", 1, 20, 10)
    
    # Verbose logging option
    verbose = st.checkbox("Verbose logging (show debug logs)")
    
    run_button = st.button("🚀 Run Tests", type="primary")

# Helper to capture logs
class LogCapture:
    def __init__(self):
        self.logs = []
        self.handler = logging.Handler()
        self.handler.emit = self.emit
        self.formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s', datefmt='%H:%M:%S')
        self.handler.setFormatter(self.formatter)

    def emit(self, record):
        self.logs.append(self.handler.format(record))

    def start(self):
        logging.getLogger().addHandler(self.handler)
        if not verbose:
            # If not verbose, set level to WARNING to avoid clutter, but still capture errors
            logging.getLogger().setLevel(logging.WARNING)
        else:
            logging.getLogger().setLevel(logging.DEBUG)

    def stop(self):
        logging.getLogger().removeHandler(self.handler)

    def get_logs(self):
        return "\n".join(self.logs)

# Main area
if run_button:
    if not dns_servers or not domains:
        st.error("Please provide both DNS servers and domains.")
    else:
        # Set up log capture
        log_capture = LogCapture()
        log_capture.start()
        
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
        
        # Stop log capture
        log_capture.stop()
        
        # Show logs if verbose or if there were warnings/errors
        if verbose or log_capture.logs:
            with st.expander("📋 Debug Logs", expanded=verbose):
                st.code(log_capture.get_logs(), language="text")
        
        # Build dataframe
        data = []
        for dns in dns_servers:
            row = {"DNS Server": dns}
            for domain in domains:
                ok, details = results[dns][domain]
                row[domain] = "✅ OK" if ok else "❌ FAIL"
            data.append(row)
        
        df = pd.DataFrame(data)
        
        # Styling function
        def color_status(val):
            if "✅" in val:
                return "background-color: #c8e6c9; color: black;"
            elif "❌" in val:
                return "background-color: #ffcdd2; color: black;"
            return ""
        
        styled_df = df.style.map(color_status, subset=[d for d in domains if d in df.columns])
        st.subheader("Results Matrix")
        st.dataframe(styled_df, use_container_width=True)
        
        # Detailed results
        st.subheader("Detailed Results")
        for dns in dns_servers:
            with st.expander(f"DNS: {dns}"):
                for domain in domains:
                    ok, details = results[dns][domain]
                    icon = "✅" if ok else "❌"
                    st.markdown(f"**{icon} {domain}**  \n{details}")
        
        # Export
        csv = df.to_csv(index=False).encode('utf-8')
        st.download_button(
            label="📥 Download Results as CSV",
            data=csv,
            file_name="dns_results.csv",
            mime="text/csv"
        )