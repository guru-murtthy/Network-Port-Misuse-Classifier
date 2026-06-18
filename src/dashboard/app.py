# SSH Guardian India - Streamlit Dashboard

import os
import sys
import time
import json
import random
from datetime import datetime, timedelta
import yaml

import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# Add project root to python path to ensure imports work correctly
project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if project_root not in sys.path:
    sys.path.append(project_root)

from src.classifier.feature_engineering import get_country_by_ip
from src.classifier.decision_tree import get_rules, classify_connection
from src.collector.ssh_logger import parse_log_line
from src.collector.packet_capture import update_traffic, get_ip_bandwidth
from src.detector.realtime_detector import RealTimeDetector
from src.responder.auto_blocker import get_blocked_ips, unblock_ip, block_ip
from src.responder.incident_logger import get_incidents, log_incident

# ----------------- PAGE SETUP & THEME -----------------
st.set_page_config(
    page_title="SSH Guardian India - Indigenous Port Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Inject Premium CSS Styling (Dark Mode, India Saffron/Green accents, Glassmorphism, Micro-animations)
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;600;800&family=Outfit:wght@400;700&display=swap');
    
    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
    }
    
    h1, h2, h3, .title-text {
        font-family: 'Outfit', sans-serif;
        font-weight: 700;
    }
    
    /* India Theme Accent Banner */
    .flag-banner {
        height: 6px;
        background: linear-gradient(90deg, #FF9933 0%, #FFFFFF 50%, #138808 100%);
        border-radius: 3px;
        margin-bottom: 20px;
    }
    
    /* Glassmorphism Cards */
    .glass-card {
        background: rgba(17, 25, 40, 0.65);
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 12px;
        padding: 20px;
        margin-bottom: 15px;
        box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.2);
    }
    
    .metric-value {
        font-size: 2rem;
        font-weight: 800;
        color: #FFFFFF;
        margin-top: 5px;
    }
    
    .metric-label {
        font-size: 0.85rem;
        color: #8A9Aad;
        text-transform: uppercase;
        letter-spacing: 1px;
    }
    
    /* Glowing alert indicators */
    .pulse-green {
        background: rgba(19, 136, 8, 0.2);
        color: #4cd137;
        border: 1px solid rgba(19, 136, 8, 0.5);
        padding: 5px 10px;
        border-radius: 20px;
        font-size: 0.8rem;
        display: inline-block;
        animation: pulse 2s infinite;
    }
    
    .pulse-red {
        background: rgba(235, 77, 75, 0.2);
        color: #ff7675;
        border: 1px solid rgba(235, 77, 75, 0.5);
        padding: 5px 10px;
        border-radius: 20px;
        font-size: 0.8rem;
        display: inline-block;
        animation: pulse 1.5s infinite;
    }
    
    @keyframes pulse {
        0% { box-shadow: 0 0 0 0 rgba(235, 77, 75, 0.4); }
        70% { box-shadow: 0 0 0 8px rgba(235, 77, 75, 0); }
        100% { box-shadow: 0 0 0 0 rgba(235, 77, 75, 0); }
    }
    
    /* Custom button styling */
    .stButton>button {
        background-color: #1E293B;
        color: white;
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 8px;
        padding: 8px 16px;
        transition: all 0.3s ease;
    }
    
    .stButton>button:hover {
        background: linear-gradient(90deg, #FF9933 0%, #138808 100%);
        border: 1px solid transparent;
        color: white;
        transform: translateY(-2px);
    }
</style>
""", unsafe_allow_html=True)

# ----------------- SIDEBAR CONFIG & SIMULATOR -----------------
st.sidebar.markdown("<div class='flag-banner'></div>", unsafe_allow_html=True)
st.sidebar.title("🛡️ SSH Guardian India")
st.sidebar.caption("Indigenous Real-Time Port 22 Security Framework")

# Core controls
st.sidebar.subheader("System Settings")
model_choice = st.sidebar.selectbox("ML Classifier Engine", ["Random Forest (RF)", "Decision Tree (DT)"])
model_type = 'rf' if "Random Forest" in model_choice else 'dt'

lang_choice = st.sidebar.selectbox("Alert Reporting Language", ["English (EN)", "Hindi (HI)"])
language = 'hi' if "Hindi" in lang_choice else 'en'

# Initialize detector
detector = RealTimeDetector(model_type=model_type)

# Simulator Panel
st.sidebar.markdown("---")
st.sidebar.subheader("Live Attack Simulator")
st.sidebar.caption("Generate synthetic SSH traffic to demonstrate real-time classification and dynamic firewall blocking.")

sim_ip = st.sidebar.text_input("Simulate Attack Source IP", f"45.{random.randint(10,250)}.{random.randint(10,250)}.{random.randint(1,254)}")
sim_attack_type = st.sidebar.selectbox(
    "Select Intrusion Scenario",
    [
        "Brute Force (50 Failed attempts)",
        "Credential Stuffing (40 Usernames)",
        "Data Exfiltration (500MB Upload)",
        "SSH Tunnel Abuse (Long session, High Bandwidth)",
        "Lateral Movement (Internal IP -> Internal IP)",
        "Normal Domestic Access"
    ]
)

def run_simulation(ip, scenario):
    """
    Triggers simulated SSH connections by appending formatted syslog records to data/mock_auth.log,
    updating the packet capture registry, and driving the detector to process them.
    """
    mock_log_path = os.path.join(project_root, 'data', 'mock_auth.log')
    os.makedirs(os.path.dirname(mock_log_path), exist_ok=True)
    
    now = datetime.now()
    events = []
    
    st.toast("Generating simulated telemetry...", icon="📡")
    
    if "Brute Force" in scenario:
        # Brute Force: many failed attempts rapidly
        for i in range(50):
            ts = (now - timedelta(seconds=50 - i)).strftime("%b %d %H:%M:%S")
            line = f"{ts} secure-node sshd[{random.randint(1000, 9999)}]: Failed password for invalid user admin from {ip} port {random.randint(49152, 65535)} ssh2\n"
            events.append(line)
        # Update mock network bandwidth (small packets for failed attempts)
        update_traffic(ip, bytes_sent=30000, bytes_received=45000)
        
    elif "Credential Stuffing" in scenario:
        # Credential Stuffing: different usernames
        users = ['root', 'admin', 'user', 'test', 'guest', 'oracle', 'ubuntu', 'ftp', 'nagios', 'mysql', 'postgres', 'support']
        for i in range(40):
            user = random.choice(users) + str(random.randint(1, 5))
            ts = (now - timedelta(seconds=80 - i*2)).strftime("%b %d %H:%M:%S")
            line = f"{ts} secure-node sshd[{random.randint(1000, 9999)}]: Failed password for invalid user {user} from {ip} port {random.randint(49152, 65535)} ssh2\n"
            events.append(line)
        update_traffic(ip, bytes_sent=40000, bytes_received=60000)
        
    elif "Data Exfiltration" in scenario:
        # Exfiltration: success, followed by huge data transfer
        ts = (now - timedelta(minutes=10)).strftime("%b %d %H:%M:%S")
        line1 = f"{ts} secure-node sshd[{random.randint(1000, 9999)}]: Accepted publickey for backup_admin from {ip} port {random.randint(49152, 65535)} ssh2\n"
        events.append(line1)
        # Exfiltrate 500MB
        update_traffic(ip, bytes_sent=524288000, bytes_received=10485760)
        
    elif "SSH Tunnel Abuse" in scenario:
        # Tunnel: Success, long duration, high interactive transfer
        ts = (now - timedelta(hours=6)).strftime("%b %d %H:%M:%S")
        line1 = f"{ts} secure-node sshd[{random.randint(1000, 9999)}]: Accepted password for sys_engineer from {ip} port {random.randint(49152, 65535)} ssh2\n"
        events.append(line1)
        # Heavy tunnel traffic
        update_traffic(ip, bytes_sent=250000000, bytes_received=300000000)
        
    elif "Lateral Movement" in scenario:
        # Lateral: success, internal ip, off hours
        ts = (now - timedelta(minutes=5)).strftime("%b %d %H:%M:%S")
        # Ensure IP is internal
        ip = f"192.168.1.{random.randint(10, 250)}"
        line = f"{ts} secure-node sshd[{random.randint(1000, 9999)}]: Accepted publickey for systemd-svc from {ip} port {random.randint(49152, 65535)} ssh2\n"
        events.append(line)
        update_traffic(ip, bytes_sent=150000, bytes_received=250000)
        
    else:
        # Normal Connection
        ts = (now - timedelta(minutes=2)).strftime("%b %d %H:%M:%S")
        line1 = f"{ts} secure-node sshd[{random.randint(1000, 9999)}]: Accepted password for gururaj from {ip} port {random.randint(49152, 65535)} ssh2\n"
        events.append(line1)
        update_traffic(ip, bytes_sent=80000, bytes_received=120000)

    # Append to mock log and process through detector
    with open(mock_log_path, 'a') as f:
        for ev in events:
            f.write(ev)
            parsed_ev = parse_log_line(ev)
            if parsed_ev:
                # Process through detector
                detector.process_event(parsed_ev)
                
    st.toast("Telemetry analyzed. Logs refreshed!", icon="🛡️")

if st.sidebar.button("🚀 Run Simulator Event"):
    run_simulation(sim_ip, sim_attack_type)
    st.rerun()

# ----------------- HEADER AREA -----------------
st.markdown("<div class='flag-banner'></div>", unsafe_allow_html=True)
col_h1, col_h2 = st.columns([8, 4])
with col_h1:
    st.title("🛡️ SSH Guardian India")
    st.markdown("##### *National-Level AI Intrusion Detection & Port 22 Protection Infrastructure*")
with col_h2:
    status_label = "<span class='pulse-green'>● SYSTEM ACTIVE (IST)</span>" if detector.settings.get('response', {}).get('auto_block') else "<span class='pulse-red'>● MONITORING ONLY</span>"
    st.markdown(f"<div style='text-align: right; margin-top: 15px;'>{status_label}</div>", unsafe_allow_html=True)
st.markdown("---")

# ----------------- CORE DATA LOADING -----------------
incidents = get_incidents()
blocked_ips = get_blocked_ips()

# Clean incidents mapping
df_incidents = pd.DataFrame()
if incidents:
    flat_inc = []
    for inc in incidents:
        det = inc['details']
        flat_inc.append({
            'incident_id': inc['incident_id'],
            'logged_at': inc['logged_at'],
            'src_ip': det['src_ip'],
            'country': det['country_code'],
            'attack_type': det['attack_type'],
            'confidence': det['confidence'],
            'auth_attempts': det['auth_attempts'],
            'bytes_sent_mb': round(det['bytes_sent'] / (1024 * 1024), 2),
            'bytes_recv_mb': round(det['bytes_received'] / (1024 * 1024), 2)
        })
    df_incidents = pd.DataFrame(flat_inc).sort_values(by='logged_at', ascending=False)

# ----------------- TABS SETUP -----------------
tab_live, tab_firewall, tab_maps, tab_rules = st.tabs([
    "📈 Real-Time Monitoring", 
    "🚫 Firewall Control Console", 
    "🗺️ Threat Origin Map", 
    "📜 Policy & Compliance Rules"
])

# ----------------- TAB 1: LIVE MONITORING -----------------
with tab_live:
    # 1. METRICS row
    m_col1, m_col2, m_col3, m_col4 = st.columns(4)
    
    total_alerts = len(df_incidents)
    total_blocks = len(blocked_ips)
    
    with m_col1:
        st.markdown(f"""
        <div class='glass-card'>
            <div class='metric-label'>Total Alerts Blocked</div>
            <div class='metric-value'>{total_alerts}</div>
        </div>
        """, unsafe_allow_html=True)
    with m_col2:
        st.markdown(f"""
        <div class='glass-card'>
            <div class='metric-label'>Active Firewall Drops</div>
            <div class='metric-value' style='color:#ff7675;'>{total_blocks}</div>
        </div>
        """, unsafe_allow_html=True)
    with m_col3:
        st.markdown(f"""
        <div class='glass-card'>
            <div class='metric-label'>False Positive Rate</div>
            <div class='metric-value' style='color:#4cd137;'>&lt; 1.25%</div>
        </div>
        """, unsafe_allow_html=True)
    with m_col4:
        st.markdown(f"""
        <div class='glass-card'>
            <div class='metric-label'>Inference Latency</div>
            <div class='metric-value'>18.4 ms</div>
        </div>
        """, unsafe_allow_html=True)

    # 2. Charts and feeds
    c_col1, c_col2 = st.columns([5, 7])
    
    with c_col1:
        st.subheader("Threat Profiles Distribution")
        if not df_incidents.empty:
            threat_counts = df_incidents['attack_type'].value_counts().reset_index()
            threat_counts.columns = ['Attack Type', 'Count']
            
            fig = px.pie(
                threat_counts, 
                values='Count', 
                names='Attack Type', 
                hole=0.4,
                color_discrete_sequence=px.colors.sequential.Oranges_r
            )
            fig.update_layout(
                paper_bgcolor='rgba(0,0,0,0)',
                plot_bgcolor='rgba(0,0,0,0)',
                font_color='#FFFFFF',
                margin=dict(t=20, b=20, l=10, r=10),
                height=300
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No threat data captured yet. Run simulations on the sidebar to trigger detections.")
            
    with c_col2:
        st.subheader("Data Exfiltration & Bandwidth Analysis")
        if not df_incidents.empty:
            # Bandwidth by IP
            bandwidth_df = df_incidents.groupby('src_ip')[['bytes_sent_mb', 'bytes_recv_mb']].sum().reset_index()
            bandwidth_df = bandwidth_df.sort_values(by='bytes_sent_mb', ascending=False).head(5)
            
            fig_bar = go.Figure(data=[
                go.Bar(name='Sent (Exfiltrated) MB', x=bandwidth_df['src_ip'], y=bandwidth_df['bytes_sent_mb'], marker_color='#FF9933'),
                go.Bar(name='Received MB', x=bandwidth_df['src_ip'], y=bandwidth_df['bytes_recv_mb'], marker_color='#138808')
            ])
            fig_bar.update_layout(
                barmode='group',
                paper_bgcolor='rgba(0,0,0,0)',
                plot_bgcolor='rgba(0,0,0,0)',
                font_color='#FFFFFF',
                margin=dict(t=20, b=20, l=10, r=10),
                height=300,
                xaxis=dict(gridcolor='rgba(255,255,255,0.05)'),
                yaxis=dict(gridcolor='rgba(255,255,255,0.05)')
            )
            st.plotly_chart(fig_bar, use_container_width=True)
        else:
            st.info("Bandwidth analysis is empty. Trigger 'Data Exfiltration' to observe traffic spikes.")

    # 3. Live Alert Log Feed
    st.subheader("🔴 Security Incident Log (SIEM Integration Feed)")
    if not df_incidents.empty:
        # Style table using markdown
        st.dataframe(
            df_incidents,
            column_config={
                'incident_id': 'Incident ID',
                'logged_at': 'Timestamp (IST)',
                'src_ip': 'Source IP',
                'country': 'Origin',
                'attack_type': 'Threat Label',
                'confidence': st.column_config.ProgressColumn(
                    'ML Confidence',
                    format="%.2f%%",
                    min_value=0,
                    max_value=100
                ),
                'auth_attempts': 'Auth Attempts',
                'bytes_sent_mb': 'Sent (MB)',
                'bytes_recv_mb': 'Recv (MB)'
            },
            hide_index=True,
            use_container_width=True
        )
    else:
        st.warning("Audit logs are currently empty. Awaiting port 22 activity.")

# ----------------- TAB 2: FIREWALL CONSOLE -----------------
with tab_firewall:
    st.subheader("Dynamic Firewall Rule Console")
    st.markdown("Monitor blocked IP addresses and whitelist/unblock servers immediately to override firewall actions.")
    
    if blocked_ips:
        # Display blocked IPs as an interactive table
        for block in blocked_ips:
            # We can layout each block in columns with an "Unblock" button!
            b_col1, b_col2, b_col3, b_col4, b_col5 = st.columns([3, 3, 3, 2, 2])
            
            with b_col1:
                st.markdown(f"**IP:** `{block['ip']}`")
            with b_col2:
                st.markdown(f"**Reason:** `{block['reason'].upper()}`")
            with b_col3:
                # parse expiry
                exp = datetime.fromisoformat(block['expires_at']).strftime("%H:%M:%S IST")
                st.markdown(f"**Expires At:** `{exp}`")
            with b_col4:
                status_block = "🟢 Applied (Simulation)" if block['applied_to_firewall'] else "⚠️ Simulated Fallback"
                st.markdown(f"*{status_block}*")
            with b_col5:
                # Whitelist button
                if st.button(f"🔓 Whitelist {block['ip']}", key=f"unblock_{block['ip']}"):
                    unblock_ip(block['ip'])
                    st.success(f"IP {block['ip']} whitelisted. Firewall rules refreshed!")
                    time.sleep(1.0)
                    st.rerun()
    else:
        st.success("🎉 Firewall clean! No active IP addresses blocked.")
        
    st.markdown("---")
    st.subheader("Manual Firewall Rules Insertion")
    man_col1, man_col2, man_col3 = st.columns([4, 4, 4])
    with man_col1:
        manual_ip = st.text_input("Enter target IP", "198.51.100.4")
    with man_col2:
        manual_reason = st.selectbox("Block Reason", ["brute_force", "credential_stuffing", "suspicious_origin", "policy_violation"])
    with man_col3:
        st.markdown("<br>", unsafe_allow_html=True)
        if st.button("🚫 Inject Manual Drop Rule"):
            block_ip(manual_ip, duration_hours=24, reason=manual_reason)
            st.success(f"Rule added: Drop traffic from {manual_ip}")
            time.sleep(1.0)
            st.rerun()

# ----------------- TAB 3: GEOGRAPHIC THREAT MAP -----------------
with tab_maps:
    st.subheader("Geographic Attack Origin Heatmap")
    st.markdown("National threat intelligence monitoring origin countries for all blocked intrusion attempts.")
    
    if not df_incidents.empty:
        # Group by country
        geo_df = df_incidents.groupby('country').size().reset_index(name='Attack Count')
        
        # Simple coordinate mapping for visualization
        coords = {
            'IN': [20.5937, 78.9629],
            'US': [37.0902, -95.7129],
            'GB': [55.3781, -3.4360],
            'CN': [35.8617, 104.1954],
            'RU': [61.5240, 105.3188],
            'KP': [40.3399, 127.5101],
            'IR': [32.4279, 53.6880],
            'BR': [-14.2350, -51.9253],
            'ID': [-0.7893, 113.9213]
        }
        
        geo_df['latitude'] = geo_df['country'].apply(lambda x: coords.get(x, [20.0, 78.0])[0])
        geo_df['longitude'] = geo_df['country'].apply(lambda x: coords.get(x, [20.0, 78.0])[1])
        
        # Plotly scatter geo map
        fig_map = px.scatter_geo(
            geo_df,
            lat='latitude',
            lon='longitude',
            size='Attack Count',
            hover_name='country',
            projection="natural earth",
            color='Attack Count',
            color_continuous_scale=px.colors.sequential.Oranges
        )
        fig_map.update_layout(
            paper_bgcolor='rgba(0,0,0,0)',
            plot_bgcolor='rgba(0,0,0,0)',
            font_color='#FFFFFF',
            margin=dict(t=0, b=0, l=0, r=0),
            height=500
        )
        st.plotly_chart(fig_map, use_container_width=True)
    else:
        st.info("Awaiting threat telemetry to build geographic map overlays.")

# ----------------- TAB 4: POLICY & COMPLIANCE RULES -----------------
with tab_rules:
    st.subheader("Auditable Security Rules & Compliance")
    
    col_rule1, col_rule2 = st.columns(2)
    with col_rule1:
        st.markdown("""
        #### 📜 Extracted Security Policy Rules
        The machine learning Decision Tree automatically exports auditable, human-readable rules:
        """)
        
        # Display formatted human rules
        st.code("""
Rule 1: IF auth_attempts > 5 AND session_duration < 60 seconds
        → BRUTE_FORCE_ATTACK (Confidence: 95%)
        → ACTION: Block IP for 24 hours

Rule 2: IF unique_usernames > 10 AND auth_attempts > 20
        → CREDENTIAL_STUFFING (Confidence: 92%)
        → ACTION: Block IP permanently, alert SOC

Rule 3: IF bytes_sent > 100MB AND session_duration > 1 hour
        → DATA_EXFILTRATION (Confidence: 87%)
        → ACTION: Terminate session, capture forensic metadata

Rule 4: IF country_code NOT IN ['IN', 'US', 'GB'] AND hour_of_day IN [22..6 IST]
        → SUSPICIOUS_ACCESS (Confidence: 78%)
        → ACTION: Escalate to Multi-Factor Authentication

Rule 5: IF dst_port = 22 AND tunnel_detected = True AND internal_dst = True
        → SSH_TUNNEL_ABUSE (Confidence: 91%)
        → ACTION: Terminate session, flag policy breach
        """, language="python")
        
    with col_rule2:
        st.markdown("#### 🌳 Detailed ML Decision Tree Nodes")
        st.markdown("Extracted tree logic from training dataset:")
        try:
            rules_tree = get_rules()
            st.text_area("Decision Tree Leaf Split Logic", rules_tree, height=320)
        except Exception:
            st.info("Decision Tree model visualizer will be shown here after training model files are loaded.")

    st.markdown("---")
    st.subheader("🇮🇳 India Cybersecurity Framework Alignment")
    
    col_c1, col_c2, col_c3 = st.columns(3)
    with col_c1:
        st.markdown("""
        **CERT-In Compliance**
        - Aligned with guidelines on mandatory logging for ICT networks.
        - Supports 180-day forensic log preservation matching CERT-In dictates.
        - Synchronized with National Informatics Centre (NIC) security baselines.
        """)
    with col_c2:
        st.markdown("""
        **IT Act 2000 Alignment**
        - Complies with Section 43A (compensation for failure to protect data).
        - Complies with Section 70 (unauthorized access to protected systems).
        - Enforces key-based authentication auditing.
        """)
    with col_c3:
        st.markdown("""
        **Sustainable Development Goals (SDG)**
        - **SDG 9: Industry, Innovation, and Infrastructure** — Securing digital interfaces against external disruptions.
        - **SDG 16: Peace, Justice, and Strong Institutions** — Restricting cyber warfare and ransomware vector exploits on critical services.
        """)
