"""XAI-IDS frontend settings."""
import os

# Where the backend API is running (see backend/common/xai_ids/config.py)
BACKEND_URL = os.environ.get("XAI_IDS_BACKEND_URL", "http://localhost:5001").rstrip("/")

HOST = os.environ.get("XAI_IDS_FRONTEND_HOST", "0.0.0.0")
PORT = int(os.environ.get("XAI_IDS_FRONTEND_PORT", 5000))

# Where the Web Injection XAI Streamlit page (SQLi · XSS · Upload) is running (linked from those incidents)
SQLI_XAI_URL = os.environ.get("SQLI_XAI_URL", "http://localhost:8501").rstrip("/")

# Component 2 Streamlit pages. Defaults match the documented local run ports.
DDOS_HTTP_XAI_URL = os.environ.get(
    "DDOS_HTTP_XAI_URL", os.environ.get("DDOS_XAI_URL", "http://localhost:8510")
).rstrip("/")
# Keep the old setting name available for existing integrations.
DDOS_XAI_URL = DDOS_HTTP_XAI_URL

# ICMP uses the consolidated network-flood page. TCP and UDP also have dedicated pages.
ICMP_XAI_URL = os.environ.get("ICMP_XAI_URL", "http://localhost:8511").rstrip("/")
DDOS_TCP_XAI_URL = os.environ.get("DDOS_TCP_XAI_URL", "http://localhost:8512").rstrip("/")
DDOS_UDP_XAI_URL = os.environ.get("DDOS_UDP_XAI_URL", "http://localhost:8513").rstrip("/")
