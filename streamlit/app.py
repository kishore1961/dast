## streamlit folder

## app.py

"""
DAST Security Scanner - Streamlit UI
Landing Page + Real-time parallel scanning with live log streaming and AI chat.
"""

import streamlit as st
import streamlit.components.v1 as components
import matplotlib.pyplot as plt
import time
import os
import re
import html
import json as json_module
from pathlib import Path
from datetime import datetime
from attacks_view import get_attacks_exists, render_attacks_report
from memory_story_view import get_memory_story_exists, render_memory_story_report
from ui_state import (
    prepare_cached_reports_state,
    prepare_clear_state,
    prepare_fresh_scan_state,
    prepare_rescan_state,
)
from streamlit_main import (
    get_scanner,
    get_chat_handler,
    ScanStatus,
    extract_domain
)

# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Deep DAST Security Scanner",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ============================================================
# SESSION STATE INITIALIZATION
# ============================================================

def init_session_state():
    """Initialize all session state variables"""
    defaults = {
        'scanner': get_scanner(),
        'chat_handler': get_chat_handler(),
        'scan_running': False,
        'agent_logs': [],
        'bot_logs': [],
        'final_logs': [],
        'application_logs': [], 
        'scan_results': None,
        'chat_history': [],
        'target_url': "",
        'chat_initialized': False,
        'current_domain': "",
        'current_log_view': "agent",
        'current_report_view': "agent",
        'chat_open': False,
        'show_reports': False,
        'scan_started': False,
        'using_cached_reports': False,
        'is_thinking': False,
        'pending_message': None,
        'current_page': 'landing',
        'current_form_index': 0,
        'current_devtools_view': 'application',
        'current_attack_run': "",
        'current_attack_file': "",
        'current_attack_scope': "linked",
        'current_attack_group': "all",
        'attack_search_query': "",
        'current_attack_page': 0,
        'current_memory_run': "",
        'current_memory_job': "",
        'current_memory_iteration': "",
        'current_memory_panel': "overview"
    }
    
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value

init_session_state()

# ============================================================
# FORCE CLOSE CHAT WHEN SCAN IS RUNNING
# ============================================================
if st.session_state.scan_running:
    st.session_state.chat_open = False
    st.session_state.is_thinking = False
    st.session_state.pending_message = None

# ============================================================
# LANDING PAGE CSS
# ============================================================

LANDING_CSS = """
<style>
/* Hide sidebar */
[data-testid="stSidebar"] {
    display: none !important;
}

.block-container {
    padding-top: 2rem;
    padding-left: 4rem;
    padding-right: 4rem;
}

/* Navbar */
.navbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding-bottom: 20px;
}

.logo {
    font-size: 28px;
    font-weight: 700;
}

.logo span {
    font-size: 14px;
    font-weight: 400;
    color: gray;
}

/* Hero */
.hero-title {
    font-size: 52px;
    font-weight: 700;
    line-height: 1.2;
    color: #1a1a2e;
}

.hero-text {
    font-size: 18px;
    color: #444;
    margin-top: 20px;
    line-height: 1.6;
}

/* Industry Cards */
.industry-card {
    border: 2px solid #22C55E;
    border-radius: 16px;
    padding: 30px;
    background-color: #F9FAFB;
    height: 220px;
}

.section-label {
    color: #7E3AF2;
    font-weight: 600;
    letter-spacing: 1px;
    font-size: 14px;
}

.section-title {
    font-size: 42px;
    font-weight: 700;
    margin-top: 10px;
    margin-bottom: 40px;
    color: #1a1a2e;
}

.industry-title {
    font-size: 22px;
    font-weight: 700;
    margin-bottom: 10px;
}

.industry-text {
    font-size: 15px;
    color: #444;
    line-height: 1.6;
}

/* Custom Try It Button */
div[data-testid="stButton"] > button {
    background: linear-gradient(135deg, #7E3AF2 0%, #5B21B6 100%) !important;
    color: white !important;
    padding: 12px 28px !important;
    border-radius: 8px !important;
    font-size: 16px !important;
    font-weight: 600 !important;
    border: none !important;
    cursor: pointer !important;
    transition: all 0.3s ease !important;
    box-shadow: 0 4px 15px rgba(126, 58, 242, 0.3) !important;
}

div[data-testid="stButton"] > button:hover {
    transform: translateY(-2px) !important;
    box-shadow: 0 6px 20px rgba(126, 58, 242, 0.4) !important;
    background: linear-gradient(135deg, #6D28D9 0%, #4C1D95 100%) !important;
}

/* CTA Section */
.cta-section {
    text-align: center;
    padding: 60px 20px;
    background: linear-gradient(135deg, #f8f9fa 0%, #e9ecef 100%);
    border-radius: 20px;
    margin-top: 40px;
}

.cta-title {
    font-size: 36px;
    font-weight: 700;
    color: #1a1a2e;
    margin-bottom: 15px;
}

.cta-text {
    font-size: 18px;
    color: #666;
    margin-bottom: 30px;
}
</style>
"""

# ============================================================
# SCANNER PAGE CSS
# ============================================================

SCANNER_CSS = """
<style>
    /* Hide sidebar completely */
    [data-testid="stSidebar"] {
        display: none !important;
    }
    
    /* Chat container styling with thicker border */
    [data-testid="stVerticalBlock"] > div:has(> [data-testid="stContainer"]) [data-testid="stContainer"] {
        background: #1a1a2e !important;
        border: 3px solid #0d6efd !important;
        border-radius: 10px !important;
        box-shadow: 0 4px 15px rgba(13, 110, 253, 0.3) !important;
    }
    
    .stApp {
        background-color: #d9edff;
    }
    
    /* Expand main content to full width */
    .main .block-container {
        max-width: 100% !important;
        padding-left: 2rem !important;
        padding-right: 2rem !important;
        padding-bottom: 100px !important;
    }

    /* Main Header */
    .main-header {
        text-align: center;
        padding: 1.5rem;
        background: linear-gradient(135deg, #1e3a5f 0%, #2d5a87 100%);
        border-radius: 12px;
        margin-bottom: 2rem;
        box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
    }
    .main-header h1 {
        color: white;
        margin: 0;
        font-size: 2rem;
    }
    .main-header p {
        color: #a0c4e8;
        margin: 0.5rem 0 0 0;
    }

    /* Scrollable Log Container */
    .log-box {
        background: #1a1a2e;
        color: #e0e0e0;
        font-family: 'Courier New', monospace;
        font-size: 14px;
        padding: 1rem;
        border-radius: 8px;
        height: 500px;
        overflow-y: auto;
        white-space: pre-wrap;
        word-wrap: break-word;
        border: 1px solid #16213e;
        box-shadow: inset 0 1px 3px rgba(0, 0, 0, 0.3);
    }

    button[key="close_chat_btn"] {
        background: linear-gradient(135deg, #dc3545 0%, #c82333 100%) !important;
        color: white !important;
        border: none !important;
        font-weight: bold !important;
    }

    .report-container {
        background: #1a1a2e;
        padding: 2rem;
        border-radius: 12px;
        border: 1px solid #16213e;
        height: 600px;
        overflow-y: auto;
        font-family: 'Courier New', Consolas, monospace;
        line-height: 1.6;
        font-size: 16px;
        color: #e0e0e0;
    }

    /* ============================================================
       JSON RAW DISPLAY STYLES
       ============================================================ */
    
    .json-report-header {
        text-align: center;
        padding: 20px;
        background: linear-gradient(135deg, #1a2e1a 0%, #1a1a2e 100%);
        border-radius: 8px;
        margin-bottom: 20px;
        border: 1px solid #00ff88;
    }
    
    .json-report-header h1 {
        color: #00ff88;
        font-size: 24px;
        margin: 0;
        text-transform: uppercase;
        letter-spacing: 2px;
    }
    
    /* JSON Section */
    .json-section {
        background: #16213e;
        border-radius: 8px;
        padding: 15px 20px;
        margin: 15px 0;
        border-left: 4px solid #00ff88;
    }
    
    .json-section-title {
        color: #00ff88;
        font-size: 16px;
        font-weight: bold;
        margin-bottom: 15px;
        text-transform: uppercase;
        letter-spacing: 1px;
        border-bottom: 1px solid #0f4030;
        padding-bottom: 8px;
    }
    
    /* JSON Info Rows */
    .json-info-row {
        display: flex;
        justify-content: space-between;
        padding: 8px 0;
        border-bottom: 1px dashed #0f4030;
    }
    
    .json-info-row:last-child {
        border-bottom: none;
    }
    
    .json-info-label {
        color: #a0a0a0;
    }
    
    .json-info-value {
        color: #00ff88;
        font-weight: bold;
    }
    
    /* JSON Code Wrapper - Scrollable container for code */
    .json-code-wrapper {
        background: #0d1117;
        border: 1px solid #30363d;
        border-radius: 6px;
        margin-top: 10px;
        max-height: 300px;
        overflow: auto;
    }
    
    /* JSON Code Block */
    .json-code-block {
        background: #0d1117;
        color: #7ee787;
        padding: 15px;
        margin: 0;
        font-family: 'Consolas', 'Monaco', 'Courier New', monospace;
        font-size: 12px;
        line-height: 1.5;
        white-space: pre;
        tab-size: 2;
    }
    
    /* Scrollbars for JSON wrapper */
    .json-code-wrapper::-webkit-scrollbar {
        width: 8px;
        height: 8px;
    }
    
    .json-code-wrapper::-webkit-scrollbar-track {
        background: #161b22;
    }
    
    .json-code-wrapper::-webkit-scrollbar-thumb {
        background: #30363d;
        border-radius: 4px;
    }
    
    .json-code-wrapper::-webkit-scrollbar-thumb:hover {
        background: #484f58;
    }

    /* ============================================================
       RECON REPORT - DARK THEME STYLES
       ============================================================ */
    
    .recon-report-header {
        text-align: center;
        padding: 20px;
        background: linear-gradient(135deg, #16213e 0%, #1a1a2e 100%);
        border-radius: 8px;
        margin-bottom: 20px;
        border: 1px solid #0f3460;
    }
    
    .recon-report-header h1 {
        color: #00d9ff;
        font-size: 24px;
        margin: 0;
        text-transform: uppercase;
        letter-spacing: 2px;
    }
    
    .recon-section {
        background: #16213e;
        border-radius: 8px;
        padding: 15px 20px;
        margin: 15px 0;
        border-left: 4px solid #0f3460;
    }
    
    .recon-section-title {
        color: #00d9ff;
        font-size: 19px;
        font-weight: bold;
        margin-bottom: 15px;
        text-transform: uppercase;
        letter-spacing: 1px;
        border-bottom: 1px solid #0f3460;
        padding-bottom: 8px;
    }
    
    .recon-subsection-title {
        color: #4fc3f7;
        font-size: 16px;
        font-weight: bold;
        margin: 20px 0 10px 0;
    }
    
    .recon-info-row {
        display: flex;
        justify-content: space-between;
        padding: 8px 0;
        border-bottom: 1px dashed #0f3460;
    }
    
    .recon-info-label {
        color: #a0a0a0;
    }
    
    .recon-info-value {
        color: #ffffff;
        font-weight: bold;
    }
    
    .recon-text {
        color: #c0c0c0;
        margin: 10px 0;
        line-height: 1.6;
    }
    
    .recon-list-item {
        color: #c0c0c0;
        padding: 5px 0;
        padding-left: 20px;
        position: relative;
    }
    
    .recon-list-item:before {
        content: "•";
        color: #00d9ff;
        position: absolute;
        left: 5px;
    }

    .recon-risk-summary {
        display: flex;
        flex-wrap: wrap;
        gap: 10px;
        margin: 15px 0;
        padding: 15px;
        background: #0f3460;
        border-radius: 8px;
    }
    
    .recon-risk-pill {
        display: inline-flex;
        align-items: center;
        padding: 8px 16px;
        border-radius: 25px;
        font-weight: bold;
        font-size: 14px;
        box-shadow: 0 2px 4px rgba(0,0,0,0.3);
    }
    
    .recon-risk-pill-critical { background: linear-gradient(135deg, #DC3545 0%, #c82333 100%); color: white; }
    .recon-risk-pill-high { background: linear-gradient(135deg, #FD7E14 0%, #e8590c 100%); color: white; }
    .recon-risk-pill-medium { background: linear-gradient(135deg, #FFC107 0%, #e0a800 100%); color: #212529; }
    .recon-risk-pill-low { background: linear-gradient(135deg, #0D6EFD 0%, #0a58ca 100%); color: white; }
    .recon-risk-pill-info { background: linear-gradient(135deg, #6C757D 0%, #5a6268 100%); color: white; }

    .recon-finding-card {
        border-radius: 8px;
        padding: 20px;
        margin: 20px 0;
        border-left: 5px solid;
    }
    
    .recon-finding-critical { background: linear-gradient(135deg, #2d1f1f 0%, #1a1a2e 100%); border-left-color: #DC3545; }
    .recon-finding-critical .recon-finding-title { color: #DC3545; }
    .recon-finding-critical .recon-finding-id { background: #DC3545; color: white; }
    
    .recon-finding-high { background: linear-gradient(135deg, #2d261f 0%, #1a1a2e 100%); border-left-color: #FD7E14; }
    .recon-finding-high .recon-finding-title { color: #FD7E14; }
    .recon-finding-high .recon-finding-id { background: #FD7E14; color: white; }
    
    .recon-finding-medium { background: linear-gradient(135deg, #2d2a1f 0%, #1a1a2e 100%); border-left-color: #FFC107; }
    .recon-finding-medium .recon-finding-title { color: #FFC107; }
    .recon-finding-medium .recon-finding-id { background: #FFC107; color: #212529; }
    
    .recon-finding-low { background: linear-gradient(135deg, #1f2433 0%, #1a1a2e 100%); border-left-color: #0D6EFD; }
    .recon-finding-low .recon-finding-title { color: #0D6EFD; }
    .recon-finding-low .recon-finding-id { background: #0D6EFD; color: white; }
    
    .recon-finding-info { background: linear-gradient(135deg, #252525 0%, #1a1a2e 100%); border-left-color: #6C757D; }
    .recon-finding-info .recon-finding-title { color: #6C757D; }
    .recon-finding-info .recon-finding-id { background: #6C757D; color: white; }
    
    .recon-finding-header {
        display: flex;
        align-items: center;
        gap: 12px;
        margin-bottom: 15px;
        flex-wrap: wrap;
    }
    
    .recon-finding-id {
        padding: 4px 10px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 12px;
        text-transform: uppercase;
    }
    
    .recon-finding-title {
        font-size: 18px;
        font-weight: bold;
        margin: 0;
        flex: 1;
    }
    
    .recon-finding-meta {
        display: flex;
        gap: 15px;
        flex-wrap: wrap;
        margin: 15px 0;
        padding: 12px;
        background: rgba(0,0,0,0.3);
        border-radius: 6px;
        font-size: 13px;
    }
    
    .recon-finding-meta-item { color: #a0a0a0; }
    .recon-finding-meta-item strong { color: #ffffff; }
    
    .recon-severity-badge {
        display: inline-block;
        padding: 3px 10px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 11px;
        text-transform: uppercase;
    }
    
    .recon-severity-critical { background: #DC3545; color: white; }
    .recon-severity-high { background: #FD7E14; color: white; }
    .recon-severity-medium { background: #FFC107; color: #212529; }
    .recon-severity-low { background: #0D6EFD; color: white; }
    .recon-severity-info { background: #6C757D; color: white; }
    
    .recon-finding-section { margin: 15px 0; }
    
    .recon-finding-section-title {
        color: #4fc3f7;
        font-size: 13px;
        font-weight: bold;
        margin-bottom: 10px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    
    .recon-evidence-box {
        background: #0a0a1a;
        border: 1px solid #16213e;
        border-radius: 6px;
        padding: 12px 15px;
        margin: 10px 0;
        font-size: 13px;
    }
    
    .recon-evidence-item {
        padding: 6px 0;
        border-bottom: 1px dashed #1a1a2e;
        color: #b0b0b0;
    }
    
    .recon-evidence-item:last-child { border-bottom: none; }
    
    .recon-impact-box {
        background: rgba(255, 193, 7, 0.1);
        border: 1px solid rgba(255, 193, 7, 0.3);
        border-radius: 6px;
        padding: 12px 15px;
        margin: 10px 0;
    }
    
    .recon-impact-item {
        padding: 6px 0;
        color: #e0e0e0;
        border-bottom: 1px dashed rgba(255, 193, 7, 0.2);
    }
    
    .recon-impact-item:last-child { border-bottom: none; }
    .recon-impact-label { color: #FFC107; font-weight: bold; }

    .recon-recommendations {
        background: linear-gradient(135deg, #0f3460 0%, #16213e 100%);
        border: 1px solid #00d9ff;
        border-radius: 8px;
        padding: 20px;
        margin: 20px 0;
    }
    
    .recon-recommendations-title {
        color: #00d9ff;
        font-size: 16px;
        font-weight: bold;
        margin-bottom: 15px;
        text-transform: uppercase;
    }
    
    .recon-recommendation-item {
        display: flex;
        align-items: flex-start;
        padding: 10px 0;
        border-bottom: 1px dashed #0f3460;
    }
    
    .recon-recommendation-item:last-child { border-bottom: none; }
    
    .recon-recommendation-number {
        background: #00d9ff;
        color: #1a1a2e;
        width: 24px;
        height: 24px;
        border-radius: 50%;
        display: flex;
        align-items: center;
        justify-content: center;
        font-weight: bold;
        font-size: 12px;
        margin-right: 12px;
        flex-shrink: 0;
    }
    
    .recon-recommendation-text { color: #e0e0e0; line-height: 1.5; }

    /* ============================================================
       BOT REPORT STYLES
       ============================================================ */
    
    .bot-report-header {
        text-align: center;
        padding: 20px;
        background: linear-gradient(135deg, #16213e 0%, #1a1a2e 100%);
        border-radius: 8px;
        margin-bottom: 20px;
        border: 1px solid #0f3460;
    }
    
    .bot-report-header h1 {
        color: #00d9ff;
        font-size: 24px;
        margin: 0;
        text-transform: uppercase;
        letter-spacing: 2px;
    }
    
    .bot-report-section {
        background: #16213e;
        border-radius: 8px;
        padding: 15px 20px;
        margin: 15px 0;
        border-left: 4px solid #0f3460;
    }
    
    .bot-report-section-title {
        color: #00d9ff;
        font-size: 16px;
        font-weight: bold;
        margin-bottom: 15px;
        text-transform: uppercase;
        letter-spacing: 1px;
        border-bottom: 1px solid #0f3460;
        padding-bottom: 8px;
    }
    
    .bot-info-row {
        display: flex;
        justify-content: space-between;
        padding: 8px 0;
        border-bottom: 1px dashed #0f3460;
    }
    
    .bot-info-label { color: #a0a0a0; }
    .bot-info-value { color: #ffffff; font-weight: bold; }
    
    .bot-severity-critical { background: linear-gradient(135deg, #b80000 0%, #8b0000 100%); color: white; padding: 4px 12px; border-radius: 4px; font-weight: bold; font-size: 12px; text-transform: uppercase; }
    .bot-severity-high { background: linear-gradient(135deg, #f31c00 0%, #cc1700 100%); color: white; padding: 4px 12px; border-radius: 4px; font-weight: bold; font-size: 12px; text-transform: uppercase; }
    .bot-severity-medium { background: linear-gradient(135deg, #ff5e00 0%, #cc4b00 100%); color: white; padding: 4px 12px; border-radius: 4px; font-weight: bold; font-size: 12px; text-transform: uppercase; }
    .bot-severity-low { background: linear-gradient(135deg, #ffd000 0%, #ccaa00 100%); color: #212529; padding: 4px 12px; border-radius: 4px; font-weight: bold; font-size: 12px; text-transform: uppercase; }
    .bot-severity-none { background: linear-gradient(135deg, #6c757d 0%, #5a6268 100%); color: white; padding: 4px 12px; border-radius: 4px; font-weight: bold; font-size: 12px; text-transform: uppercase; }
    
    .bot-progress-container { display: flex; align-items: center; margin: 8px 0; }
    .bot-progress-label { width: 150px; color: #a0a0a0; font-size: 13px; }
    .bot-progress-bar { flex: 1; height: 20px; background: #0f3460; border-radius: 10px; overflow: hidden; margin: 0 10px; }
    .bot-progress-fill { height: 100%; border-radius: 10px; transition: width 0.3s ease; }
    .bot-progress-fill-critical { background: linear-gradient(90deg, #b80000, #ff0000); }
    .bot-progress-fill-high { background: linear-gradient(90deg, #f31c00, #ff4d4d); }
    .bot-progress-fill-medium { background: linear-gradient(90deg, #ff5e00, #ff8533); }
    .bot-progress-fill-low { background: linear-gradient(90deg, #ffd000, #ffdd33); }
    .bot-progress-fill-none { background: linear-gradient(90deg, #6c757d, #adb5bd); }
    .bot-progress-value { width: 50px; text-align: right; color: #ffffff; font-weight: bold; }
    
    .bot-layer-card { background: #0f3460; border-radius: 8px; padding: 15px; margin: 10px 0; border-left: 4px solid; }
    .bot-layer-card-critical { border-left-color: #b80000; }
    .bot-layer-card-high { border-left-color: #f31c00; }
    .bot-layer-card-medium { border-left-color: #ff5e00; }
    .bot-layer-card-low { border-left-color: #ffd000; }
    .bot-layer-card-none { border-left-color: #6c757d; }
    
    .bot-layer-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
    .bot-layer-name { color: #ffffff; font-weight: bold; font-size: 15px; }
    .bot-layer-score { color: #a0a0a0; font-size: 13px; }
    
    .bot-component { display: flex; align-items: center; padding: 6px 0; font-size: 13px; }
    .bot-component-icon { width: 20px; margin-right: 10px; }
    .bot-component-detected { color: #00ff88; }
    .bot-component-not-detected { color: #666666; }
    .bot-component-severity { margin-left: auto; font-size: 11px; padding: 2px 8px; border-radius: 3px; }

    /* Chat styles */
    .chat-user {
        background: #007bff;
        color: white;
        padding: 12px 16px;
        border-radius: 18px 18px 4px 18px;
        margin: 8px 0;
        margin-left: 20%;
        font-size: 1.1rem;
        word-wrap: break-word;
    }
    .chat-assistant {
        background: #16213e;
        color: #e0e0e0;
        padding: 12px 16px;
        border-radius: 18px 18px 18px 4px;
        margin: 8px 0;
        margin-right: 20%;
        font-size: 1.1rem;
        border: 1px solid #0f3460;
        word-wrap: break-word;
    }
    
    .chat-thinking {
        background: linear-gradient(135deg, #16213e 0%, #1a1a2e 100%);
        color: #e0e0e0;
        padding: 15px 20px;
        border-radius: 18px 18px 18px 4px;
        margin: 8px 0;
        margin-right: 20%;
        font-size: 1.1rem;
        border: 1px solid #0f3460;
        display: flex;
        align-items: center;
        gap: 12px;
    }
    
    .thinking-dots { display: flex; gap: 4px; align-items: center; }
    .thinking-dots span {
        width: 8px;
        height: 8px;
        background-color: #00d9ff;
        border-radius: 50%;
        animation: thinking-bounce 1.4s infinite ease-in-out both;
    }
    .thinking-dots span:nth-child(1) { animation-delay: -0.32s; }
    .thinking-dots span:nth-child(2) { animation-delay: -0.16s; }
    .thinking-dots span:nth-child(3) { animation-delay: 0s; }
    
    @keyframes thinking-bounce {
        0%, 80%, 100% { transform: scale(0); opacity: 0.5; }
        40% { transform: scale(1); opacity: 1; }
    }
    
    .thinking-emoji { font-size: 2rem; animation: thinking-pulse 1.5s infinite; }
    
    @keyframes thinking-pulse {
        0%, 100% { transform: scale(1); }
        50% { transform: scale(1.1); }
    }

    .existing-reports-banner {
        background: linear-gradient(135deg, #28a745 0%, #20c997 100%);
        color: white;
        padding: 15px 20px;
        border-radius: 10px;
        margin-bottom: 15px;
        box-shadow: 0 4px 10px rgba(40, 167, 69, 0.3);
    }
    .existing-reports-banner h4 { margin: 0 0 10px 0; font-size: 16px; }
    .existing-reports-banner p { margin: 5px 0; font-size: 14px; opacity: 0.9; }
    
    [data-testid="stSpinner"] > div > span { display: none !important; }
</style>
"""

# ============================================================
# RECON REPORT - MARKDOWN TO HTML CONVERTER
# ============================================================

def convert_recon_report_to_html(markdown_content: str) -> str:
    """Convert security report markdown to dark-themed styled HTML with individual finding colors."""
    
    lines = markdown_content.split('\n')
    html_parts = []
    
    in_finding = False
    current_finding_severity = None
    in_evidence = False
    in_impact = False
    in_summary = False
    current_section = None
    
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        
        if re.match(r'^</?div.*?>$', line) or re.match(r'^</?span.*?>$', line):
            i += 1
            continue
        
        if re.match(r'^<span style="color:', line):
            i += 1
            continue
        
        if line.startswith('# ') and ('Security Assessment Report' in line or 'Production-Ready' in line):
            html_parts.append('<div class="recon-report-header">')
            html_parts.append('<h1>🛡️ Recon Security Assessment Report</h1>')
            html_parts.append('</div>')
            i += 1
            continue
        
        if '## 1. Document Information' in line or '## Document Information' in line:
            html_parts.append('<div class="recon-section">')
            html_parts.append('<div class="recon-section-title">📄 Document Information</div>')
            current_section = "doc_info"
            i += 1
            continue
        
        if '## 2. Executive Summary' in line or '## Executive Summary' in line:
            if current_section:
                html_parts.append('</div>')
            html_parts.append('<div class="recon-section">')
            html_parts.append('<div class="recon-section-title">📋 Executive Summary</div>')
            current_section = "exec_summary"
            i += 1
            continue
        
        if '## 3. Risk Summary' in line or '## Risk Summary' in line:
            if current_section:
                html_parts.append('</div>')
            html_parts.append('<div class="recon-section">')
            html_parts.append('<div class="recon-section-title">📊 Risk Summary</div>')
            html_parts.append('<div class="recon-risk-summary">')
            
            j = i + 1
            while j < len(lines) and j < i + 15:
                risk_line = lines[j].strip()
                
                if risk_line.startswith('## ') or risk_line == '---':
                    break
                
                critical_match = re.search(r'Critical:\s*(\d+)', risk_line)
                high_match = re.search(r'High:\s*(\d+)', risk_line)
                medium_match = re.search(r'Medium:\s*(\d+)', risk_line)
                low_match = re.search(r'Low:\s*(\d+)', risk_line)
                info_match = re.search(r'Informational:\s*(\d+)', risk_line)
                
                if critical_match:
                    html_parts.append(f'<span class="recon-risk-pill recon-risk-pill-critical">🔴 Critical: {critical_match.group(1)}</span>')
                if high_match:
                    html_parts.append(f'<span class="recon-risk-pill recon-risk-pill-high">🟠 High: {high_match.group(1)}</span>')
                if medium_match:
                    html_parts.append(f'<span class="recon-risk-pill recon-risk-pill-medium">🟡 Medium: {medium_match.group(1)}</span>')
                if low_match:
                    html_parts.append(f'<span class="recon-risk-pill recon-risk-pill-low">🔵 Low: {low_match.group(1)}</span>')
                if info_match:
                    html_parts.append(f'<span class="recon-risk-pill recon-risk-pill-info">⚪ Info: {info_match.group(1)}</span>')
                
                j += 1
            
            html_parts.append('</div>')
            html_parts.append('</div>')
            current_section = None
            i = j
            continue
        
        if '## 4. Attack Surface' in line or '## Attack Surface' in line:
            if current_section:
                html_parts.append('</div>')
            html_parts.append('<div class="recon-section">')
            html_parts.append('<div class="recon-section-title">🎯 Attack Surface Overview</div>')
            current_section = "attack_surface"
            i += 1
            continue
        
        if '## 5. Detailed Findings' in line or '## Detailed Findings' in line:
            if current_section:
                html_parts.append('</div>')
            html_parts.append('<div class="recon-section">')
            html_parts.append('<div class="recon-section-title">🔍 Detailed Findings</div>')
            current_section = "findings"
            i += 1
            continue
        
        if '## 6. Security Configuration' in line or '## Security Configuration' in line:
            if in_finding:
                if in_evidence:
                    html_parts.append('</div></div>')
                    in_evidence = False
                if in_impact:
                    html_parts.append('</div></div>')
                    in_impact = False
                html_parts.append('</div>')
                in_finding = False
            if current_section:
                html_parts.append('</div>')
            html_parts.append('<div class="recon-section">')
            html_parts.append('<div class="recon-section-title">⚙️ Security Configuration Review</div>')
            current_section = "security_config"
            i += 1
            continue
        
        if '## Immediate Recommendations' in line or 'Immediate Recommendations' in line:
            if in_finding:
                if in_evidence:
                    html_parts.append('</div></div>')
                    in_evidence = False
                if in_impact:
                    html_parts.append('</div></div>')
                    in_impact = False
                html_parts.append('</div>')
                in_finding = False
            if current_section:
                html_parts.append('</div>')
            html_parts.append('<div class="recon-recommendations">')
            html_parts.append('<div class="recon-recommendations-title">🚨 Immediate Recommendations</div>')
            current_section = "recommendations"
            i += 1
            continue
        
        if line.startswith('## '):
            if in_finding:
                if in_evidence:
                    html_parts.append('</div></div>')
                    in_evidence = False
                if in_impact:
                    html_parts.append('</div></div>')
                    in_impact = False
                html_parts.append('</div>')
                in_finding = False
            if current_section:
                html_parts.append('</div>')
            section_title = line[3:].strip()
            html_parts.append('<div class="recon-section">')
            html_parts.append(f'<div class="recon-section-title">{section_title}</div>')
            current_section = "generic"
            i += 1
            continue
        
        find_match = re.match(r'^###\s*(FIND-\d+):\s*(.+)$', line)
        if find_match:
            if in_finding:
                if in_evidence:
                    html_parts.append('</div></div>')
                    in_evidence = False
                if in_impact:
                    html_parts.append('</div></div>')
                    in_impact = False
                html_parts.append('</div>')
            
            finding_id = find_match.group(1)
            finding_title = find_match.group(2)
            
            severity = "info"
            for j in range(i+1, min(i+15, len(lines))):
                sev_line = lines[j].strip()
                if '**Severity:**' in sev_line or 'Severity:' in sev_line:
                    if 'Critical' in sev_line:
                        severity = "critical"
                    elif 'High' in sev_line:
                        severity = "high"
                    elif 'Medium' in sev_line:
                        severity = "medium"
                    elif 'Low' in sev_line:
                        severity = "low"
                    break
            
            current_finding_severity = severity
            
            html_parts.append(f'<div class="recon-finding-card recon-finding-{severity}">')
            html_parts.append(f'<div class="recon-finding-header">')
            html_parts.append(f'<span class="recon-finding-id">{finding_id}</span>')
            html_parts.append(f'<span class="recon-finding-title">{finding_title}</span>')
            html_parts.append('</div>')
            
            in_finding = True
            i += 1
            continue
        
        if line.startswith('### ') and not find_match:
            subsection_title = line[4:].strip()
            html_parts.append(f'<div class="recon-subsection-title">{subsection_title}</div>')
            i += 1
            continue
        
        if in_finding:
            severity_match = re.match(r'\*\*Severity:\*\*\s*(\w+)', line)
            if severity_match:
                sev = severity_match.group(1)
                sev_lower = sev.lower()
                
                html_parts.append('<div class="recon-finding-meta">')
                html_parts.append(f'<span class="recon-finding-meta-item"><strong>Severity:</strong> <span class="recon-severity-badge recon-severity-{sev_lower}">{sev}</span></span>')
                
                j = i + 1
                while j < len(lines) and j < i + 5:
                    meta_line = lines[j].strip()
                    if meta_line.startswith('**Asset:**'):
                        asset = meta_line.replace('**Asset:**', '').strip()
                        html_parts.append(f'<span class="recon-finding-meta-item"><strong>Asset:</strong> {asset}</span>')
                    elif meta_line.startswith('**CWE:**'):
                        cwe = meta_line.replace('**CWE:**', '').strip()
                        html_parts.append(f'<span class="recon-finding-meta-item"><strong>CWE:</strong> {cwe}</span>')
                    elif meta_line.startswith('**Risk Rating:**'):
                        rating = meta_line.replace('**Risk Rating:**', '').strip()
                        html_parts.append(f'<span class="recon-finding-meta-item"><strong>Risk:</strong> {rating}</span>')
                    elif meta_line.startswith('####') or meta_line.startswith('###'):
                        break
                    j += 1
                
                html_parts.append('</div>')
                i = j
                continue
        
        if line.startswith('#### '):
            section_name = line[5:].strip()
            
            if in_evidence:
                html_parts.append('</div></div>')
                in_evidence = False
            if in_impact:
                html_parts.append('</div></div>')
                in_impact = False
            if in_summary:
                html_parts.append('</div>')
                in_summary = False
            
            if 'Finding Summary' in section_name:
                html_parts.append('<div class="recon-finding-section">')
                html_parts.append('<div class="recon-finding-section-title">📝 Finding Summary</div>')
                in_summary = True
            elif 'Evidence' in section_name:
                html_parts.append('<div class="recon-finding-section">')
                html_parts.append('<div class="recon-finding-section-title">🔍 Evidence</div>')
                html_parts.append('<div class="recon-evidence-box">')
                in_evidence = True
            elif 'Impact' in section_name:
                html_parts.append('<div class="recon-finding-section">')
                html_parts.append('<div class="recon-finding-section-title">⚡ Impact</div>')
                html_parts.append('<div class="recon-impact-box">')
                in_impact = True
            else:
                html_parts.append('<div class="recon-finding-section">')
                html_parts.append(f'<div class="recon-finding-section-title">{section_name}</div>')
            
            i += 1
            continue
        
        if current_section == "recommendations":
            num_match = re.match(r'^(\d+)\.\s+\*\*(.+?)\*\*(.*)$', line)
            if num_match:
                num = num_match.group(1)
                bold_text = num_match.group(2)
                rest_text = num_match.group(3)
                html_parts.append('<div class="recon-recommendation-item">')
                html_parts.append(f'<span class="recon-recommendation-number">{num}</span>')
                html_parts.append(f'<span class="recon-recommendation-text"><strong>{bold_text}</strong>{rest_text}</span>')
                html_parts.append('</div>')
                i += 1
                continue
        
        if line.startswith('- '):
            content = line[2:].strip()
            content = process_inline_formatting(content)
            
            if in_evidence:
                html_parts.append(f'<div class="recon-evidence-item">• {content}</div>')
            elif in_impact:
                impact_match = re.match(r'\*\*(.+?):\*\*\s*(.+)', content)
                if impact_match:
                    label = impact_match.group(1)
                    value = impact_match.group(2)
                    html_parts.append(f'<div class="recon-impact-item"><span class="recon-impact-label">{label}:</span> {value}</div>')
                else:
                    html_parts.append(f'<div class="recon-impact-item">• {content}</div>')
            else:
                html_parts.append(f'<div class="recon-list-item">{content}</div>')
            
            i += 1
            continue
        
        if line == '---':
            if in_evidence:
                html_parts.append('</div></div>')
                in_evidence = False
            if in_impact:
                html_parts.append('</div></div>')
                in_impact = False
            if in_summary:
                html_parts.append('</div>')
                in_summary = False
            i += 1
            continue
        
        if line and not line.startswith('#'):
            content = process_inline_formatting(line)
            
            kv_match = re.match(r'^\*\*(.+?):\*\*\s*(.+)', line)
            if kv_match and current_section in ["doc_info", "attack_surface"]:
                key = kv_match.group(1)
                value = process_inline_formatting(kv_match.group(2))
                html_parts.append(f'<div class="recon-info-row"><span class="recon-info-label">{key}</span><span class="recon-info-value">{value}</span></div>')
            elif in_evidence:
                html_parts.append(f'<div class="recon-evidence-item">{content}</div>')
            elif in_summary or current_section == "exec_summary" or current_section == "security_config":
                html_parts.append(f'<div class="recon-text">{content}</div>')
            elif line:
                html_parts.append(f'<div class="recon-text">{content}</div>')
        
        i += 1
    
    if in_evidence:
        html_parts.append('</div></div>')
    if in_impact:
        html_parts.append('</div></div>')
    if in_summary:
        html_parts.append('</div>')
    if in_finding:
        html_parts.append('</div>')
    if current_section:
        html_parts.append('</div>')
    
    return '\n'.join(html_parts)


def process_inline_formatting(text: str) -> str:
    """Process inline markdown formatting"""
    text = re.sub(r'<span[^>]*>', '', text)
    text = re.sub(r'</span>', '', text)
    text = re.sub(r'<div[^>]*>', '', text)
    text = re.sub(r'</div>', '', text)
    text = re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', text)
    text = re.sub(r'\*(.+?)\*', r'<em>\1</em>', text)
    text = re.sub(r'`([^`]+)`', r'<code style="background:#0a0a1a;padding:2px 6px;border-radius:3px;color:#00d9ff;">\1</code>', text)
    return text
# ============================================================
# BOT REPORT - TEXT TO HTML CONVERTER
# ============================================================

def convert_bot_report_to_html(text_content: str) -> str:
    """Convert bot management report text to styled HTML."""
    
    lines = text_content.strip().split('\n')
    html_parts = []
    
    html_parts.append('<div class="bot-report-header">')
    html_parts.append('<h1>🤖 Bot Management Assessment</h1>')
    html_parts.append('</div>')
    
    current_section = None
    i = 0
    
    while i < len(lines):
        line = lines[i].strip()
        
        if not line or line.startswith('===') or line.startswith('---'):
            i += 1
            continue
        
        if 'BOT MANAGEMENT ASSESSMENT SUMMARY' in line:
            i += 1
            continue
        
        if line in ['SEVERITY', 'DETECTION', 'LAYER BREAKDOWN']:
            current_section = line
            html_parts.append(f'<div class="bot-report-section">')
            html_parts.append(f'<div class="bot-report-section-title">{line}</div>')
            i += 1
            continue
        
        if ':' in line and current_section != 'LAYER BREAKDOWN':
            parts = line.split(':', 1)
            if len(parts) == 2:
                key = parts[0].strip()
                value = parts[1].strip()
                
                severity_class = get_bot_severity_class(value)
                
                if key in ['Overall', 'Protection', 'Bypass (est)', 'Strongest', 'Weakest', 'Score', 'Classification', 'Active Layers', 'URL', 'Domain', 'Mode', 'Timestamp', 'Duration', 'Modules']:
                    html_parts.append('<div class="bot-info-row">')
                    html_parts.append(f'<span class="bot-info-label">{key}</span>')
                    if severity_class:
                        html_parts.append(f'<span class="{severity_class}">{value}</span>')
                    else:
                        html_parts.append(f'<span class="bot-info-value">{value}</span>')
                    html_parts.append('</div>')
            i += 1
            continue
        
        if current_section == 'DETECTION' and '[' in line and ']' in line:
            match = re.match(r'(\w+)\s+\[([█░]+)\]\s+(\d+)', line)
            if match:
                module_name = match.group(1)
                score = int(match.group(3))
                severity_class = get_score_severity_class(score)
                
                html_parts.append('<div class="bot-progress-container">')
                html_parts.append(f'<span class="bot-progress-label">{module_name}</span>')
                html_parts.append('<div class="bot-progress-bar">')
                html_parts.append(f'<div class="bot-progress-fill {severity_class}" style="width: {score}%;"></div>')
                html_parts.append('</div>')
                html_parts.append(f'<span class="bot-progress-value">{score}</span>')
                html_parts.append('</div>')
            i += 1
            continue
        
        if current_section == 'LAYER BREAKDOWN':
            layer_match = re.match(r'^(\w+(?:\s+\w+)*)\s+(CRITICAL|HIGH|MEDIUM|LOW|NONE)\s+(\d+)/100\s+\((\d+)/(\d+)\s+components\)', line)
            if layer_match:
                layer_name = layer_match.group(1)
                severity = layer_match.group(2)
                score = layer_match.group(3)
                detected = layer_match.group(4)
                total = layer_match.group(5)
                
                card_class = f"bot-layer-card-{severity.lower()}"
                severity_class = f"bot-severity-{severity.lower()}"
                
                html_parts.append(f'<div class="bot-layer-card {card_class}">')
                html_parts.append('<div class="bot-layer-header">')
                html_parts.append(f'<span class="bot-layer-name">{layer_name}</span>')
                html_parts.append(f'<span class="{severity_class}">{severity}</span>')
                html_parts.append(f'<span class="bot-layer-score">{score}/100 ({detected}/{total})</span>')
                html_parts.append('</div>')
                
                i += 1
                while i < len(lines):
                    comp_line = lines[i].strip()
                    if not comp_line or comp_line.startswith('===') or comp_line.startswith('---'):
                        i += 1
                        continue
                    
                    if re.match(r'^(\w+(?:\s+\w+)*)\s+(CRITICAL|HIGH|MEDIUM|LOW|NONE)\s+\d+/100', comp_line):
                        break
                    
                    if comp_line.startswith('□') or comp_line.startswith('■'):
                        is_detected = comp_line.startswith('■')
                        comp_content = comp_line[1:].strip()
                        
                        comp_severity = None
                        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                            if sev in comp_content:
                                comp_severity = sev
                                break
                        
                        icon = '✓' if is_detected else '○'
                        icon_class = 'bot-component-detected' if is_detected else 'bot-component-not-detected'
                        
                        html_parts.append(f'<div class="bot-component">')
                        html_parts.append(f'<span class="bot-component-icon {icon_class}">{icon}</span>')
                        html_parts.append(f'<span class="{icon_class}">{comp_content}</span>')
                        if comp_severity and is_detected:
                            sev_class = f"bot-severity-{comp_severity.lower()}"
                            html_parts.append(f'<span class="bot-component-severity {sev_class}">{comp_severity}</span>')
                        html_parts.append('</div>')
                    
                    i += 1
                
                html_parts.append('</div>')
                continue
        
        if line in ['SEVERITY', 'DETECTION', 'LAYER BREAKDOWN'] and current_section:
            html_parts.append('</div>')
        
        i += 1
    
    if current_section:
        html_parts.append('</div>')
    
    return '\n'.join(html_parts)


# ============================================================
# ATTACK SURFACE JSON - RAW JSON RENDERER
# ============================================================


def render_attack_surface_json(domain: str) -> str:
    """Render attack_surface.json in RAW JSON format with proper display."""
    
    base_path = Path(__file__).parent.parent
    html_parts = []

    # Header
    html_parts.append('<div class="json-report-header">')
    html_parts.append('<h1>🎯 Attack Surface Report</h1>')
    html_parts.append('</div>')

    attack_surface_file = base_path / "Output" / domain / "attack_surface.json"

    # Check if file exists
    if not attack_surface_file.exists():
        html_parts.append('<div class="json-section">')
        html_parts.append('<div class="recon-text">⏳ attack_surface.json not found. Run a scan to generate results.</div>')
        html_parts.append('</div>')
        return '\n'.join(html_parts)

    try:
        # Read raw content
        raw_content = attack_surface_file.read_text(encoding='utf-8')
        
        # Parse JSON
        attack_data = json_module.loads(raw_content)
        
        # Pretty-print with proper indentation
        pretty_json = json_module.dumps(attack_data, indent=2, ensure_ascii=False)
        
        # Calculate stats for info section
        if isinstance(attack_data, dict):
            total_keys = len(attack_data)
            total_items = sum(
                len(v) if isinstance(v, list) else 1
                for v in attack_data.values()
            )
        elif isinstance(attack_data, list):
            total_keys = 1
            total_items = len(attack_data)
        else:
            total_keys = 0
            total_items = 0
        
        # File info section
        html_parts.append('<div class="json-section">')
        html_parts.append('<div class="json-section-title">📊 File Information</div>')
        html_parts.append(f'<div class="json-info-row"><span class="json-info-label">File Path</span><span class="json-info-value">Output/{domain}/attack_surface.json</span></div>')
        html_parts.append(f'<div class="json-info-row"><span class="json-info-label">Total Keys</span><span class="json-info-value">{total_keys}</span></div>')
        html_parts.append(f'<div class="json-info-row"><span class="json-info-label">Total Items</span><span class="json-info-value">{total_items}</span></div>')
        html_parts.append('</div>')
        
        # Raw JSON section - use st.code style formatting
        html_parts.append('<div class="json-section">')
        html_parts.append('<div class="json-section-title">📄 Raw JSON Data</div>')
        html_parts.append('</div>')
        
        # Store the JSON for display using st.code
        return {
            "html": '\n'.join(html_parts),
            "json_data": pretty_json,
            "has_json": True
        }

    except json_module.JSONDecodeError as e:
        html_parts.append('<div class="json-section">')
        html_parts.append(f'<div class="recon-text">⚠️ Invalid JSON format: {str(e)}</div>')
        html_parts.append('</div>')
    except Exception as e:
        html_parts.append('<div class="json-section">')
        html_parts.append(f'<div class="recon-text">⚠️ Could not read attack_surface.json: {str(e)}</div>')
        html_parts.append('</div>')

    return {
        "html": '\n'.join(html_parts),
        "json_data": None,
        "has_json": False
    }


def syntax_highlight_json(json_str: str) -> str:
    """Apply syntax highlighting to JSON string for display."""
    
    # First escape HTML characters
    escaped = html.escape(json_str)
    
    # Apply syntax highlighting with regex
    # Highlight keys (strings followed by :)
    escaped = re.sub(
        r'(&quot;)(.*?)(&quot;)(\s*:)',
        r'<span class="json-key">\1\2\3</span>\4',
        escaped
    )
    
    # Highlight string values (strings not followed by :)
    escaped = re.sub(
        r'(&quot;)(.*?)(&quot;)(?!\s*:)',
        r'<span class="json-string">\1\2\3</span>',
        escaped
    )
    
    # Highlight numbers
    escaped = re.sub(
        r':\s*(\d+\.?\d*)',
        r': <span class="json-number">\1</span>',
        escaped
    )
    
    # Highlight booleans and null
    escaped = re.sub(
        r'\b(true|false|null)\b',
        r'<span class="json-boolean">\1</span>',
        escaped
    )
    
    # Highlight brackets and braces
    escaped = re.sub(r'(\[|\])', r'<span class="json-bracket">\1</span>', escaped)
    escaped = re.sub(r'(\{|\})', r'<span class="json-brace">\1</span>', escaped)
    
    return escaped



def get_bot_severity_class(value: str) -> str:
    value_upper = value.upper()
    if 'CRITICAL' in value_upper:
        return 'bot-severity-critical'
    elif 'HIGH' in value_upper:
        return 'bot-severity-high'
    elif 'MEDIUM' in value_upper:
        return 'bot-severity-medium'
    elif 'LOW' in value_upper:
        return 'bot-severity-low'
    elif 'NONE' in value_upper:
        return 'bot-severity-none'
    return ''


def get_score_severity_class(score: int) -> str:
    if score >= 75:
        return 'bot-progress-fill-critical'
    elif score >= 50:
        return 'bot-progress-fill-high'
    elif score >= 25:
        return 'bot-progress-fill-medium'
    elif score > 0:
        return 'bot-progress-fill-low'
    else:
        return 'bot-progress-fill-none'

def highlight_json_sections(json_str: str) -> str:
    """
    Simple highlighting:
    - Values inside applicable_attacks array → RED
    - "name": "tool_name" ONLY inside rag_tool_matches → GREEN
    """
    
    escaped = html.escape(json_str)
    
    # 1. Highlight values inside applicable_attacks - RED
    def highlight_attack_values(match):
        full_match = match.group(0)
        highlighted = re.sub(
            r'(&quot;)([^&]+?)(&quot;)',
            r'<span style="color: #ff6b6b; font-weight: bold;">\1\2\3</span>',
            full_match
        )
        return highlighted
    
    escaped = re.sub(
        r'(&quot;applicable_attacks&quot;\s*:\s*\[)(.*?)(\])',
        highlight_attack_values,
        escaped,
        flags=re.DOTALL
    )
    
    # 2. Highlight "name": "value" ONLY inside rag_tool_matches - GREEN
    def highlight_tool_names(match):
        full_match = match.group(0)
        # Now highlight "name": "value" only within this section
        highlighted = re.sub(
            r'(&quot;name&quot;\s*:\s*&quot;)([^&]+?)(&quot;)',
            r'<span style="color: #50fa7b; font-weight: bold;">\1\2\3</span>',
            full_match
        )
        return highlighted
    
    escaped = re.sub(
        r'(&quot;rag_tool_matches&quot;\s*:\s*\[)(.*?)(\]\s*\})',
        highlight_tool_names,
        escaped,
        flags=re.DOTALL
    )
    
    return escaped

def highlight_recon_attacks_json(json_str: str) -> str:
    """
    Highlighting for Recon Attacks (output.json):
    - "category": "value" → RED
    - "name": "value" inside findings → RED  
    - "name": "value" inside rag_output → GREEN
    """
    
    escaped = html.escape(json_str)
    lines = escaped.split('\n')
    result_lines = []
    
    in_rag_output = False
    in_findings = False
    brace_count = 0
    
    for line in lines:
        # Track if we're inside rag_output
        if '&quot;rag_output&quot;' in line:
            in_rag_output = True
            brace_count = 0
        
        # Track if we're inside findings
        if '&quot;findings&quot;' in line:
            in_findings = True
        
        # Count braces to know when rag_output ends
        if in_rag_output:
            brace_count += line.count('[') - line.count(']')
            if brace_count <= 0 and ']' in line:
                in_rag_output = False
        
        # Highlight "category" - RED
        if '&quot;category&quot;' in line:
            line = re.sub(
                r'(&quot;category&quot;\s*:\s*&quot;)([^&]+?)(&quot;)',
                r'<span style="color: #ff6b6b; font-weight: bold;">\1\2\3</span>',
                line
            )
        
        # Highlight "name" based on context
        elif '&quot;name&quot;' in line:
            if in_rag_output:
                # Inside rag_output → GREEN
                line = re.sub(
                    r'(&quot;name&quot;\s*:\s*&quot;)([^&]+?)(&quot;)',
                    r'<span style="color: #50fa7b; font-weight: bold;">\1\2\3</span>',
                    line
                )
            elif in_findings:
                # Inside findings (but not rag_output) → RED
                line = re.sub(
                    r'(&quot;name&quot;\s*:\s*&quot;)([^&]+?)(&quot;)',
                    r'<span style="color: #ff6b6b; font-weight: bold;">\1\2\3</span>',
                    line
                )
        
        result_lines.append(line)
    
    return '\n'.join(result_lines)


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def get_status_icon(status: ScanStatus) -> str:
    icons = {
        ScanStatus.RUNNING: "⏳",
        ScanStatus.COMPLETED: "✅",
        ScanStatus.FAILED: "❌"
    }
    return icons.get(status, "⚪")


def format_logs_html(logs: list, max_lines: int = 300) -> str:
    if not logs:
        return "Waiting for logs..."
    recent_logs = logs[-max_lines:]
    escaped_logs = []
    for log in recent_logs:
        log = log.replace("&", "&amp;")
        log = log.replace("<", "&lt;")
        log = log.replace(">", "&gt;")
        escaped_logs.append(log)
    return "\n".join(escaped_logs)


def process_new_logs():
    scanner = st.session_state.scanner
    new_logs = scanner.get_new_logs()

    for log_entry in new_logs:
        source = log_entry.get("source")
        timestamp = time.strftime('%H:%M:%S')

        if "line" in log_entry:
            line = log_entry['line']
            line = re.sub(r'\x1b\[[0-9;]*m', '', line)
            log_line = f"[{timestamp}] {line}"

            if source == "agent":
                st.session_state.agent_logs.append(log_line)
            elif source == "bot":
                st.session_state.bot_logs.append(log_line)
            elif source == "final":
                st.session_state.final_logs.append(log_line)
            elif source == "application":
                st.session_state.application_logs.append(log_line)

        elif log_entry.get("event") == "finished":
            return_code = log_entry.get('return_code', 'N/A')
            status_line = f"[{timestamp}] ═══ Process finished (exit code: {return_code}) ═══"
            if source == "agent":
                st.session_state.agent_logs.append(status_line)
            elif source == "bot":
                st.session_state.bot_logs.append(status_line)
            elif source == "final":
                st.session_state.final_logs.append(status_line)
            elif source == "application":
                st.session_state.application_logs.append(status_line)

        elif log_entry.get("event") == "error":
            error = log_entry.get('error', 'Unknown')
            error_line = f"[{timestamp}] ❌ ERROR: {error}"
            if source == "agent":
                st.session_state.agent_logs.append(error_line)
            elif source == "bot":
                st.session_state.bot_logs.append(error_line)
            elif source == "final":
                st.session_state.final_logs.append(error_line)
            elif source == "application":
                st.session_state.application_logs.append(error_line)


def get_recon_report_path(domain: str) -> dict:
    base_path = Path(__file__).parent.parent
    report_path = base_path / "reports" / domain / "report.md"
    
    result = {
        "exists": report_path.exists(),
        "path": str(report_path),
        "relative_path": f"reports/{domain}/report.md",
        "content": ""
    }
    
    if report_path.exists():
        try:
            with open(report_path, 'r', encoding='utf-8') as f:
                result["content"] = f.read()
        except Exception as e:
            result["content"] = f"Error reading file: {str(e)}"
    
    return result


def get_bot_report_path(domain: str) -> dict:
    base_path = Path(__file__).parent.parent
    results_dir = base_path / "results" / domain / "runs"
    
    result = {
        "exists": False,
        "path": "",
        "relative_path": "",
        "timestamp": "",
        "folder_name": "",
        "content": ""
    }
    
    if not results_dir.exists():
        return result
    
    run_folders = []
    for folder in results_dir.iterdir():
        if folder.is_dir():
            folder_name = folder.name
            try:
                timestamp_str = folder_name[:19]
                timestamp = datetime.strptime(timestamp_str, "%Y-%m-%d_%H-%M-%S")
                run_folders.append({
                    "folder": folder,
                    "timestamp": timestamp,
                    "name": folder_name
                })
            except (ValueError, IndexError):
                continue
    
    if not run_folders:
        return result
    
    run_folders.sort(key=lambda x: x["timestamp"], reverse=True)
    latest = run_folders[0]
    summary_path = latest["folder"] / "summary.txt"
    
    result = {
        "exists": summary_path.exists(),
        "path": str(summary_path),
        "relative_path": f"results/{domain}/runs/{latest['name']}/summary.txt",
        "timestamp": latest["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
        "folder_name": latest["name"],
        "content": ""
    }
    
    if summary_path.exists():
        try:
            with open(summary_path, 'r', encoding='utf-8') as f:
                result["content"] = f.read()
        except Exception as e:
            result["content"] = f"Error reading file: {str(e)}"
    
    return result


def get_final_report_exists(domain: str) -> bool:
    """Check if attack_surface.json exists for the domain."""
    base_path = Path(__file__).parent.parent
    return (base_path / "Output" / domain / "attack_surface.json").exists()


def get_modified_forms(domain: str) -> list:
    """Get list of form JSON files from modified folder."""
    base_path = Path(__file__).parent.parent
    modified_dir = base_path / "Output" / domain / "modified"
    
    if not modified_dir.exists():
        return []
    
    # Find all forms_*.json files
    form_files = []
    for file in sorted(modified_dir.glob("forms_*.json")):
        # Extract the index number from filename (forms_0.json -> 0)
        try:
            index = int(file.stem.split('_')[1])
            form_files.append({
                "index": index,
                "filename": file.name,
                "path": str(file),
                "exists": True
            })
        except (IndexError, ValueError):
            continue
    
    # Sort by index
    form_files.sort(key=lambda x: x["index"])
    return form_files


def get_attack_surfaces_exists(domain: str) -> bool:
    """Check if modified folder with form files exists."""
    base_path = Path(__file__).parent.parent
    modified_dir = base_path / "Output" / domain / "modified"
    
    if not modified_dir.exists():
        return False
    
    # Check if any forms_*.json files exist
    form_files = list(modified_dir.glob("forms_*.json"))
    return len(form_files) > 0

def get_recon_attacks_exists(domain: str) -> bool:
    """Check if output.json exists for the domain (RAG enrichment output)."""
    base_path = Path(__file__).parent.parent
    return (base_path / "Output" / domain / "output.json").exists()

def get_devtools_exists(domain: str) -> dict:
    """Check which DevTools files exist for the domain."""
    base_path = Path(__file__).parent.parent
    output_dir = base_path / "Output" / domain
    
    return {
        "application": (output_dir / "application.json").exists(),
        "memory": (output_dir / "memory.json").exists(),
        "performance": (output_dir / "performance.json").exists(),
        "lighthouse": (output_dir / "lighthouse.json").exists(),
        "any_exists": (
            (output_dir / "application.json").exists() or
            (output_dir / "memory.json").exists() or
            (output_dir / "performance.json").exists() or
            (output_dir / "lighthouse.json").exists()
        )
    }


def render_form_json(domain: str, form_index: int):
    """Render a specific form JSON file with simple highlighting."""
    
    base_path = Path(__file__).parent.parent
    form_file = base_path / "Output" / domain / "modified" / f"forms_{form_index}.json"
    
    st.markdown(f"**📝 Form {form_index} Details**")
    
    json_display = f'<div class="recon-text">⏳ forms_{form_index}.json not found.</div>'
    total_keys = 0
    total_items = 0
    file_found = False
    
    if form_file.exists():
        try:
            raw_content = form_file.read_text(encoding='utf-8')
            form_data = json_module.loads(raw_content)
            pretty_json = json_module.dumps(form_data, indent=2, ensure_ascii=False)
            
            # ✨ Apply simple highlighting
            highlighted_json = highlight_json_sections(pretty_json)
            
            if isinstance(form_data, dict):
                total_keys = len(form_data)
                total_items = sum(len(v) if isinstance(v, list) else 1 for v in form_data.values())
            elif isinstance(form_data, list):
                total_keys = len(form_data)
                total_items = sum(
                    len(item) if isinstance(item, (dict, list)) else 1 
                    for item in form_data
                )
            
            json_display = highlighted_json
            file_found = True
            
        except json_module.JSONDecodeError as e:
            json_display = f'<div class="recon-text">⚠️ Invalid JSON: {html.escape(str(e))}</div>'
        except Exception as e:
            json_display = f'<div class="recon-text">⚠️ Error: {html.escape(str(e))}</div>'
    
    if file_found:
        html_code = f'''
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                * {{ margin: 0; padding: 0; box-sizing: border-box; }}
                
                body {{
                    font-family: 'Courier New', Consolas, monospace;
                    background: #1a1a2e;
                    color: #e0e0e0;
                    padding: 20px;
                    line-height: 1.6;
                }}
                
                .form-report-header {{
                    text-align: center;
                    padding: 20px;
                    background: linear-gradient(135deg, #2e1a2e 0%, #1a1a2e 100%);
                    border-radius: 8px;
                    margin-bottom: 20px;
                    border: 1px solid #ff6b9d;
                }}
                
                .form-report-header h1 {{
                    color: #ff6b9d;
                    font-size: 24px;
                    margin: 0;
                    text-transform: uppercase;
                    letter-spacing: 2px;
                }}
                
                .form-section {{
                    background: #16213e;
                    border-radius: 8px;
                    padding: 15px 20px;
                    margin: 15px 0;
                    border-left: 4px solid #ff6b9d;
                }}
                
                .form-section-title {{
                    color: #ff6b9d;
                    font-size: 16px;
                    font-weight: bold;
                    margin-bottom: 15px;
                    text-transform: uppercase;
                    letter-spacing: 1px;
                    border-bottom: 1px solid #3d1a3d;
                    padding-bottom: 8px;
                }}
                
                .form-info-row {{
                    display: flex;
                    justify-content: space-between;
                    padding: 10px 0;
                    border-bottom: 1px dashed #3d1a3d;
                    font-size: 15px;
                }}
                
                .form-info-row:last-child {{ border-bottom: none; }}
                .form-info-label {{ color: #a0a0a0; }}
                .form-info-value {{ color: #ff6b9d; font-weight: bold; }}
                
                .form-code-wrapper {{
                    background: #0d1117;
                    border: 1px solid #30363d;
                    border-radius: 6px;
                    margin-top: 10px;
                    max-height: 500px;
                    overflow: auto;
                }}
                
                .form-code-block {{
                    background: #0d1117;
                    color: #e0e0e0;
                    padding: 20px;
                    margin: 0;
                    font-family: 'Consolas', 'Monaco', 'Courier New', monospace;
                    font-size: 14px;
                    line-height: 1.6;
                    white-space: pre;
                    tab-size: 2;
                }}
                
                .form-code-wrapper::-webkit-scrollbar {{ width: 10px; height: 10px; }}
                .form-code-wrapper::-webkit-scrollbar-track {{ background: #161b22; border-radius: 5px; }}
                .form-code-wrapper::-webkit-scrollbar-thumb {{ background: #30363d; border-radius: 5px; }}
                .form-code-wrapper::-webkit-scrollbar-thumb:hover {{ background: #484f58; }}
                
                .recon-text {{ color: #ffc107; font-size: 16px; }}
            </style>
        </head>
        <body>
            <div class="form-report-header">
                <h1>📝 Form {form_index} - Attack Surface</h1>
            </div>
            
            <div class="form-section">
                <div class="form-section-title">📊 File Information</div>
                <div class="form-info-row">
                    <span class="form-info-label">File Path</span>
                    <span class="form-info-value">Output/{domain}/modified/forms_{form_index}.json</span>
                </div>
                <div class="form-info-row">
                    <span class="form-info-label">Total Keys</span>
                    <span class="form-info-value">{total_keys}</span>
                </div>
                <div class="form-info-row">
                    <span class="form-info-label">Total Items</span>
                    <span class="form-info-value">{total_items}</span>
                </div>
            </div>
            
            <div class="form-section">
                <div class="form-section-title">📄 Raw JSON Data</div>
                <div class="form-code-wrapper">
                    <pre class="form-code-block">{json_display}</pre>
                </div>
            </div>
        </body>
        </html>
        '''
    else:
        html_code = f'''
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: monospace; background: #1a1a2e; color: #e0e0e0; padding: 20px; }}
                .form-report-header {{ text-align: center; padding: 20px; background: #2e1a2e; border-radius: 8px; border: 1px solid #ff6b9d; }}
                .form-report-header h1 {{ color: #ff6b9d; font-size: 24px; margin: 0; }}
                .form-section {{ background: #16213e; border-radius: 8px; padding: 15px 20px; margin: 15px 0; border-left: 4px solid #ff6b9d; }}
                .recon-text {{ color: #ffc107; font-size: 16px; }}
            </style>
        </head>
        <body>
            <div class="form-report-header"><h1>📝 Form {form_index}</h1></div>
            <div class="form-section">{json_display}</div>
        </body>
        </html>
        '''
    
    components.html(html_code, height=750, scrolling=True)


def render_attack_surfaces(domain: str):
    """Render the Attacks-Tools view with form selection buttons."""
    
    st.markdown("**🎯 Attacks-Tools - Form Analysis**")
    
    # Get list of form files
    form_files = get_modified_forms(domain)
    
    if not form_files:
        st.warning(f"⚠️ No form files found in Output/{domain}/modified/")
        return
    
    # Display info about available forms
    st.markdown(f"**Found {len(form_files)} form(s) in modified folder:**")
    
    # Create buttons for each form
    num_forms = len(form_files)
    
    # Calculate number of columns (max 6 per row)
    cols_per_row = min(num_forms, 6)
    
    # Create form selection buttons
    form_cols = st.columns(cols_per_row)
    
    for i, form_info in enumerate(form_files):
        col_index = i % cols_per_row
        with form_cols[col_index]:
            btn_type = "primary" if st.session_state.current_form_index == form_info["index"] else "secondary"
            if st.button(
                f"📝 Form {form_info['index']}", 
                key=f"form_btn_{form_info['index']}", 
                use_container_width=True,
                type=btn_type
            ):
                st.session_state.current_form_index = form_info["index"]
                st.rerun()
    
    st.markdown("---")
    
    # Render the selected form
    render_form_json(domain, st.session_state.current_form_index)

def render_recon_attacks(domain: str):
    """Render the Recon Attacks output.json with highlighting."""
    
    base_path = Path(__file__).parent.parent
    output_file = base_path / "Output" / domain / "output.json"
    
    st.markdown("**🔬 Recon Attacks - RAG Enrichment Output**")
    
    json_display = '<div class="recon-text">⏳ output.json not found.</div>'
    total_keys = 0
    total_items = 0
    file_found = False
    
    if output_file.exists():
        try:
            raw_content = output_file.read_text(encoding='utf-8')
            output_data = json_module.loads(raw_content)
            pretty_json = json_module.dumps(output_data, indent=2, ensure_ascii=False)
            
            # ✨ Use the NEW highlighting function for Recon Attacks
            highlighted_json = highlight_recon_attacks_json(pretty_json)
            
            if isinstance(output_data, dict):
                total_keys = len(output_data)
                total_items = sum(len(v) if isinstance(v, list) else 1 for v in output_data.values())
            elif isinstance(output_data, list):
                total_keys = len(output_data)
                total_items = sum(
                    len(item) if isinstance(item, (dict, list)) else 1 
                    for item in output_data
                )
            
            json_display = highlighted_json
            file_found = True
            
        except json_module.JSONDecodeError as e:
            json_display = f'<div class="recon-text">⚠️ Invalid JSON: {html.escape(str(e))}</div>'
        except Exception as e:
            json_display = f'<div class="recon-text">⚠️ Error: {html.escape(str(e))}</div>'
    
    if file_found:
        html_code = f'''
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                * {{ margin: 0; padding: 0; box-sizing: border-box; }}
                
                body {{
                    font-family: 'Courier New', Consolas, monospace;
                    background: #1a1a2e;
                    color: #e0e0e0;
                    padding: 20px;
                    line-height: 1.6;
                }}
                
                .recon-attacks-header {{
                    text-align: center;
                    padding: 20px;
                    background: linear-gradient(135deg, #2e1a1a 0%, #1a1a2e 100%);
                    border-radius: 8px;
                    margin-bottom: 20px;
                    border: 1px solid #ff6b6b;
                }}
                
                .recon-attacks-header h1 {{
                    color: #ff6b6b;
                    font-size: 24px;
                    margin: 0;
                    text-transform: uppercase;
                    letter-spacing: 2px;
                }}
                
                .recon-attacks-section {{
                    background: #16213e;
                    border-radius: 8px;
                    padding: 15px 20px;
                    margin: 15px 0;
                    border-left: 4px solid #ff6b6b;
                }}
                
                .recon-attacks-section-title {{
                    color: #ff6b6b;
                    font-size: 16px;
                    font-weight: bold;
                    margin-bottom: 15px;
                    text-transform: uppercase;
                    letter-spacing: 1px;
                    border-bottom: 1px solid #3d1a1a;
                    padding-bottom: 8px;
                }}
                
                .recon-attacks-info-row {{
                    display: flex;
                    justify-content: space-between;
                    padding: 10px 0;
                    border-bottom: 1px dashed #3d1a1a;
                    font-size: 15px;
                }}
                
                .recon-attacks-info-row:last-child {{ border-bottom: none; }}
                .recon-attacks-info-label {{ color: #a0a0a0; }}
                .recon-attacks-info-value {{ color: #ff6b6b; font-weight: bold; }}
                
                .recon-attacks-code-wrapper {{
                    background: #0d1117;
                    border: 1px solid #30363d;
                    border-radius: 6px;
                    margin-top: 10px;
                    max-height: 500px;
                    overflow: auto;
                }}
                
                .recon-attacks-code-block {{
                    background: #0d1117;
                    color: #e0e0e0;
                    padding: 20px;
                    margin: 0;
                    font-family: 'Consolas', 'Monaco', 'Courier New', monospace;
                    font-size: 14px;
                    line-height: 1.6;
                    white-space: pre;
                    tab-size: 2;
                }}
                
                .recon-attacks-code-wrapper::-webkit-scrollbar {{ width: 10px; height: 10px; }}
                .recon-attacks-code-wrapper::-webkit-scrollbar-track {{ background: #161b22; border-radius: 5px; }}
                .recon-attacks-code-wrapper::-webkit-scrollbar-thumb {{ background: #30363d; border-radius: 5px; }}
                .recon-attacks-code-wrapper::-webkit-scrollbar-thumb:hover {{ background: #484f58; }}
                
                .recon-text {{ color: #ffc107; font-size: 16px; }}
            </style>
        </head>
        <body>
            <div class="recon-attacks-header">
                <h1>🔬 Recon Attacks - RAG Enrichment</h1>
            </div>
            
            <div class="recon-attacks-section">
                <div class="recon-attacks-section-title">📊 File Information</div>
                <div class="recon-attacks-info-row">
                    <span class="recon-attacks-info-label">File Path</span>
                    <span class="recon-attacks-info-value">Output/{domain}/output.json</span>
                </div>
                <div class="recon-attacks-info-row">
                    <span class="recon-attacks-info-label">Total Keys</span>
                    <span class="recon-attacks-info-value">{total_keys}</span>
                </div>
                <div class="recon-attacks-info-row">
                    <span class="recon-attacks-info-label">Total Items</span>
                    <span class="recon-attacks-info-value">{total_items}</span>
                </div>
            </div>
            
            <div class="recon-attacks-section">
                <div class="recon-attacks-section-title">📄 Raw JSON Data</div>
                <div class="recon-attacks-code-wrapper">
                    <pre class="recon-attacks-code-block">{json_display}</pre>
                </div>
            </div>
        </body>
        </html>
        '''
    else:
        html_code = f'''
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: monospace; background: #1a1a2e; color: #e0e0e0; padding: 20px; }}
                .recon-attacks-header {{ text-align: center; padding: 20px; background: #2e1a1a; border-radius: 8px; border: 1px solid #ff6b6b; }}
                .recon-attacks-header h1 {{ color: #ff6b6b; font-size: 24px; margin: 0; }}
                .recon-attacks-section {{ background: #16213e; border-radius: 8px; padding: 15px 20px; margin: 15px 0; border-left: 4px solid #ff6b6b; }}
                .recon-text {{ color: #ffc107; font-size: 16px; }}
            </style>
        </head>
        <body>
            <div class="recon-attacks-header"><h1>🔬 Recon Attacks</h1></div>
            <div class="recon-attacks-section">{json_display}</div>
        </body>
        </html>
        '''
    
    components.html(html_code, height=750, scrolling=True)


def render_devtools_analysis(domain: str):
    """Render the DevTools Analysis view with sub-buttons."""
    
    st.markdown("**🛠️ DevTools Analysis**")
    
    # Sub-buttons for each DevTools report
    col_btn1, col_btn2, col_btn3, col_btn4, col_spacer = st.columns([1, 1, 1, 1, 2])
    
    with col_btn1:
        if st.button("📦 Application", use_container_width=True,
                     type="primary" if st.session_state.current_devtools_view == "application" else "secondary",
                     key="devtools_application_btn"):
            st.session_state.current_devtools_view = "application"
            st.rerun()
    
    with col_btn2:
        if st.button("🧠 Memory", use_container_width=True,
                     type="primary" if st.session_state.current_devtools_view == "memory" else "secondary",
                     key="devtools_memory_btn"):
            st.session_state.current_devtools_view = "memory"
            st.rerun()
    
    with col_btn3:
        if st.button("⚡ Performance", use_container_width=True,
                     type="primary" if st.session_state.current_devtools_view == "performance" else "secondary",
                     key="devtools_performance_btn"):
            st.session_state.current_devtools_view = "performance"
            st.rerun()
    
    with col_btn4:
        if st.button("🔦 Lighthouse", use_container_width=True,
                     type="primary" if st.session_state.current_devtools_view == "lighthouse" else "secondary",
                     key="devtools_lighthouse_btn"):
            st.session_state.current_devtools_view = "lighthouse"
            st.rerun()
    
    st.markdown("---")
    
    # Render selected DevTools report
    render_devtools_json(domain, st.session_state.current_devtools_view)


def render_devtools_json(domain: str, report_type: str):
    """Render a specific DevTools JSON file."""
    
    base_path = Path(__file__).parent.parent
    file_path = base_path / "Output" / domain / f"{report_type}.json"
    
    # Icons and titles for each report type
    report_info = {
        "application": {"icon": "📦", "title": "Application", "color": "#3498db"},
        "memory": {"icon": "🧠", "title": "Memory", "color": "#9b59b6"},
        "performance": {"icon": "⚡", "title": "Performance", "color": "#f39c12"},
        "lighthouse": {"icon": "🔦", "title": "Lighthouse", "color": "#2ecc71"}
    }
    
    info = report_info.get(report_type, {"icon": "📄", "title": report_type.capitalize(), "color": "#95a5a6"})
    
    json_display = f'<div class="recon-text">⏳ {report_type}.json not found.</div>'
    total_keys = 0
    total_items = 0
    file_found = False
    
    if file_path.exists():
        try:
            raw_content = file_path.read_text(encoding='utf-8')
            json_data = json_module.loads(raw_content)
            pretty_json = json_module.dumps(json_data, indent=2, ensure_ascii=False)
            
            # Escape HTML characters
            escaped_json = html.escape(pretty_json)
            
            if isinstance(json_data, dict):
                total_keys = len(json_data)
                total_items = sum(len(v) if isinstance(v, list) else 1 for v in json_data.values())
            elif isinstance(json_data, list):
                total_keys = len(json_data)
                total_items = sum(
                    len(item) if isinstance(item, (dict, list)) else 1 
                    for item in json_data
                )
            
            json_display = escaped_json
            file_found = True
            
        except json_module.JSONDecodeError as e:
            json_display = f'<div class="recon-text">⚠️ Invalid JSON: {html.escape(str(e))}</div>'
        except Exception as e:
            json_display = f'<div class="recon-text">⚠️ Error: {html.escape(str(e))}</div>'
    
    if file_found:
        html_code = f'''
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                * {{ margin: 0; padding: 0; box-sizing: border-box; }}
                
                body {{
                    font-family: 'Courier New', Consolas, monospace;
                    background: #1a1a2e;
                    color: #e0e0e0;
                    padding: 20px;
                    line-height: 1.6;
                }}
                
                .devtools-header {{
                    text-align: center;
                    padding: 20px;
                    background: linear-gradient(135deg, #1a2e3e 0%, #1a1a2e 100%);
                    border-radius: 8px;
                    margin-bottom: 20px;
                    border: 1px solid {info["color"]};
                }}
                
                .devtools-header h1 {{
                    color: {info["color"]};
                    font-size: 24px;
                    margin: 0;
                    text-transform: uppercase;
                    letter-spacing: 2px;
                }}
                
                .devtools-section {{
                    background: #16213e;
                    border-radius: 8px;
                    padding: 15px 20px;
                    margin: 15px 0;
                    border-left: 4px solid {info["color"]};
                }}
                
                .devtools-section-title {{
                    color: {info["color"]};
                    font-size: 16px;
                    font-weight: bold;
                    margin-bottom: 15px;
                    text-transform: uppercase;
                    letter-spacing: 1px;
                    border-bottom: 1px solid #0f3460;
                    padding-bottom: 8px;
                }}
                
                .devtools-info-row {{
                    display: flex;
                    justify-content: space-between;
                    padding: 10px 0;
                    border-bottom: 1px dashed #0f3460;
                    font-size: 15px;
                }}
                
                .devtools-info-row:last-child {{ border-bottom: none; }}
                .devtools-info-label {{ color: #a0a0a0; }}
                .devtools-info-value {{ color: {info["color"]}; font-weight: bold; }}
                
                .devtools-code-wrapper {{
                    background: #0d1117;
                    border: 1px solid #30363d;
                    border-radius: 6px;
                    margin-top: 10px;
                    max-height: 500px;
                    overflow: auto;
                }}
                
                .devtools-code-block {{
                    background: #0d1117;
                    color: #e0e0e0;
                    padding: 20px;
                    margin: 0;
                    font-family: 'Consolas', 'Monaco', 'Courier New', monospace;
                    font-size: 14px;
                    line-height: 1.6;
                    white-space: pre;
                    tab-size: 2;
                }}
                
                .devtools-code-wrapper::-webkit-scrollbar {{ width: 10px; height: 10px; }}
                .devtools-code-wrapper::-webkit-scrollbar-track {{ background: #161b22; border-radius: 5px; }}
                .devtools-code-wrapper::-webkit-scrollbar-thumb {{ background: #30363d; border-radius: 5px; }}
                .devtools-code-wrapper::-webkit-scrollbar-thumb:hover {{ background: #484f58; }}
                
                .recon-text {{ color: #ffc107; font-size: 16px; }}
            </style>
        </head>
        <body>
            <div class="devtools-header">
                <h1>{info["icon"]} {info["title"]} Report</h1>
            </div>
            
            <div class="devtools-section">
                <div class="devtools-section-title">📊 File Information</div>
                <div class="devtools-info-row">
                    <span class="devtools-info-label">File Path</span>
                    <span class="devtools-info-value">Output/{domain}/{report_type}.json</span>
                </div>
                <div class="devtools-info-row">
                    <span class="devtools-info-label">Total Keys</span>
                    <span class="devtools-info-value">{total_keys}</span>
                </div>
                <div class="devtools-info-row">
                    <span class="devtools-info-label">Total Items</span>
                    <span class="devtools-info-value">{total_items}</span>
                </div>
            </div>
            
            <div class="devtools-section">
                <div class="devtools-section-title">📄 Raw JSON Data</div>
                <div class="devtools-code-wrapper">
                    <pre class="devtools-code-block">{json_display}</pre>
                </div>
            </div>
        </body>
        </html>
        '''
    else:
        html_code = f'''
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: monospace; background: #1a1a2e; color: #e0e0e0; padding: 20px; }}
                .devtools-header {{ text-align: center; padding: 20px; background: #1a2e3e; border-radius: 8px; border: 1px solid {info["color"]}; }}
                .devtools-header h1 {{ color: {info["color"]}; font-size: 24px; margin: 0; }}
                .devtools-section {{ background: #16213e; border-radius: 8px; padding: 15px 20px; margin: 15px 0; border-left: 4px solid {info["color"]}; }}
                .recon-text {{ color: #ffc107; font-size: 16px; }}
            </style>
        </head>
        <body>
            <div class="devtools-header"><h1>{info["icon"]} {info["title"]} Report</h1></div>
            <div class="devtools-section">{json_display}</div>
        </body>
        </html>
        '''
    
    components.html(html_code, height=750, scrolling=True)

def check_existing_reports(domain: str) -> dict:
    recon_report = get_recon_report_path(domain)
    bot_report = get_bot_report_path(domain)
    final_exists = get_final_report_exists(domain)
    attack_surfaces_exists = get_attack_surfaces_exists(domain)
    recon_attacks_exists = get_recon_attacks_exists(domain)
    attacks_exists = get_attacks_exists(domain)
    memory_story_exists = get_memory_story_exists(domain)
    devtools_exists = get_devtools_exists(domain)

    return {
        "recon_exists": recon_report["exists"],
        "bot_exists": bot_report["exists"],
        "final_exists": final_exists,
        "attack_surfaces_exists": attack_surfaces_exists,
        "recon_attacks_exists": recon_attacks_exists,
        "attacks_exists": attacks_exists,
        "memory_story_exists": memory_story_exists,
        "devtools_exists": devtools_exists["any_exists"],
        "any_exists": (
            recon_report["exists"] or 
            bot_report["exists"] or 
            final_exists or 
            attack_surfaces_exists or 
            recon_attacks_exists or
            attacks_exists or
            memory_story_exists or
            devtools_exists["any_exists"]
        ),
        "both_exist": recon_report["exists"] and bot_report["exists"],
        "recon_report": recon_report,
        "bot_report": bot_report
    }


def load_cached_reports(domain: str):
    st.session_state.scan_results = {
        "agent": {"status": "cached"},
        "bot": {"status": "cached"},
        "final": {"status": "cached"},
        "agent_status": "completed",
        "bot_status": "completed",
        "final_status": "completed",
        "domain": domain
    }
    prepare_cached_reports_state(st.session_state, domain)
    
    chat_handler = st.session_state.chat_handler
    if chat_handler.initialize(domain):
        st.session_state.chat_initialized = True


def start_fresh_scan(target_url: str):
    prepare_fresh_scan_state(st.session_state, target_url, extract_domain(target_url))

    scanner = st.session_state.scanner
    scanner.start_scan(target_url)
    st.session_state.scan_running = True


def stop_scan():
    scanner = st.session_state.scanner
    scanner.stop_scan()
    st.session_state.scan_running = False


def render_scrollable_logs(logs: list, title: str, status: str):
    log_content = format_logs_html(logs)
    st.markdown(f"**{title}** ({status})")
    st.markdown(f"""
    <div class="log-box" id="log-container">
        <pre>{log_content}</pre>
    </div>
    """, unsafe_allow_html=True)


def render_recon_report(domain: str):
    report = get_recon_report_path(domain)
    st.markdown("**📋 Reconnaissance Security Report**")
    if not report["exists"] or not report["content"]:
        st.warning(f"⚠️ Report not found: {report['relative_path']}")
        return
    styled_html = convert_recon_report_to_html(report["content"])
    st.markdown(f'<div class="report-container">{styled_html}</div>', unsafe_allow_html=True)


def render_bot_report(domain: str):
    report = get_bot_report_path(domain)
    st.markdown("**🤖 Bot Management Assessment Report**")
    if not report["exists"] or not report["content"]:
        st.warning(f"⚠️ Report not found: {report['relative_path']}")
        return
    styled_html = convert_bot_report_to_html(report["content"])
    st.markdown(f'<div class="report-container">{styled_html}</div>', unsafe_allow_html=True)


def _load_attack_surface_report_data(domain: str) -> tuple[str, int, int, bool]:
    """Load Output/<domain>/attack_surface.json and compute the summary stats
    render_final_report() displays. Extracted from render_final_report() (was one
    ~250-line function mixing file I/O and HTML templating) — pure data loading,
    no Streamlit/session_state access, so it's independently testable."""
    base_path = Path(__file__).parent.parent
    attack_surface_file = base_path / "Output" / domain / "attack_surface.json"

    json_display = '<div class="recon-text">⏳ attack_surface.json not found.</div>'
    total_keys = 0
    total_items = 0
    file_found = False

    if attack_surface_file.exists():
        try:
            raw_content = attack_surface_file.read_text(encoding='utf-8')
            attack_data = json_module.loads(raw_content)
            pretty_json = json_module.dumps(attack_data, indent=2, ensure_ascii=False)

            escaped_json = html.escape(pretty_json)

            if isinstance(attack_data, dict):
                total_keys = len(attack_data)
                total_items = sum(len(v) if isinstance(v, list) else 1 for v in attack_data.values())
            elif isinstance(attack_data, list):
                total_keys = 1
                total_items = len(attack_data)

            json_display = escaped_json
            file_found = True

        except json_module.JSONDecodeError as e:
            json_display = f'<div class="recon-text">⚠️ Invalid JSON: {html.escape(str(e))}</div>'
        except Exception as e:
            json_display = f'<div class="recon-text">⚠️ Error: {html.escape(str(e))}</div>'

    return json_display, total_keys, total_items, file_found


def _build_final_report_html(domain: str, json_display: str, total_keys: int,
                              total_items: int, file_found: bool) -> str:
    """Build the standalone HTML document render_final_report() embeds via
    components.html(). Extracted alongside _load_attack_surface_report_data() —
    pure string templating, no Streamlit/session_state access."""
    if file_found:
        html_code = f'''
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                * {{
                    margin: 0;
                    padding: 0;
                    box-sizing: border-box;
                }}
                
                body {{
                    font-family: 'Courier New', Consolas, monospace;
                    background: #1a1a2e;
                    color: #e0e0e0;
                    padding: 20px;
                    line-height: 1.6;
                }}
                
                .json-report-header {{
                    text-align: center;
                    padding: 20px;
                    background: linear-gradient(135deg, #1a2e1a 0%, #1a1a2e 100%);
                    border-radius: 8px;
                    margin-bottom: 20px;
                    border: 1px solid #00ff88;
                }}
                
                .json-report-header h1 {{
                    color: #00ff88;
                    font-size: 24px;
                    margin: 0;
                    text-transform: uppercase;
                    letter-spacing: 2px;
                }}
                
                .json-section {{
                    background: #16213e;
                    border-radius: 8px;
                    padding: 15px 20px;
                    margin: 15px 0;
                    border-left: 4px solid #00ff88;
                }}
                
                .json-section-title {{
                    color: #00ff88;
                    font-size: 16px;
                    font-weight: bold;
                    margin-bottom: 15px;
                    text-transform: uppercase;
                    letter-spacing: 1px;
                    border-bottom: 1px solid #0f4030;
                    padding-bottom: 8px;
                }}
                
                .json-info-row {{
                    display: flex;
                    justify-content: space-between;
                    padding: 10px 0;
                    border-bottom: 1px dashed #0f4030;
                    font-size: 15px;
                }}
                
                .json-info-row:last-child {{
                    border-bottom: none;
                }}
                
                .json-info-label {{
                    color: #a0a0a0;
                }}
                
                .json-info-value {{
                    color: #00ff88;
                    font-weight: bold;
                }}
                
                .json-code-wrapper {{
                    background: #0d1117;
                    border: 1px solid #30363d;
                    border-radius: 6px;
                    margin-top: 10px;
                    max-height: 500px;
                    overflow: auto;
                }}
                
                .json-code-block {{
                    background: #0d1117;
                    color: #7ee787;
                    padding: 20px;
                    margin: 0;
                    font-family: 'Consolas', 'Monaco', 'Courier New', monospace;
                    font-size: 14px;
                    line-height: 1.6;
                    white-space: pre;
                    tab-size: 2;
                }}
                
                /* Scrollbar */
                .json-code-wrapper::-webkit-scrollbar {{
                    width: 10px;
                    height: 10px;
                }}
                
                .json-code-wrapper::-webkit-scrollbar-track {{
                    background: #161b22;
                    border-radius: 5px;
                }}
                
                .json-code-wrapper::-webkit-scrollbar-thumb {{
                    background: #30363d;
                    border-radius: 5px;
                }}
                
                .json-code-wrapper::-webkit-scrollbar-thumb:hover {{
                    background: #484f58;
                }}
                
                .json-code-wrapper::-webkit-scrollbar-corner {{
                    background: #161b22;
                }}
            </style>
        </head>
        <body>
            <div class="json-report-header">
                <h1>🎯 Attack Surface Report</h1>
            </div>
            
            <div class="json-section">
                <div class="json-section-title">📊 File Information</div>
                <div class="json-info-row">
                    <span class="json-info-label">File Path</span>
                    <span class="json-info-value">Output/{domain}/attack_surface.json</span>
                </div>
                <div class="json-info-row">
                    <span class="json-info-label">Total Keys</span>
                    <span class="json-info-value">{total_keys}</span>
                </div>
                <div class="json-info-row">
                    <span class="json-info-label">Total Items</span>
                    <span class="json-info-value">{total_items}</span>
                </div>
            </div>
            
            <div class="json-section">
                <div class="json-section-title">📄 Raw JSON Data</div>
                <div class="json-code-wrapper">
                    <pre class="json-code-block">{json_display}</pre>
                </div>
            </div>
        </body>
        </html>
        '''
    else:
        html_code = f'''
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{
                    font-family: 'Courier New', Consolas, monospace;
                    background: #1a1a2e;
                    color: #e0e0e0;
                    padding: 20px;
                }}
                .json-report-header {{
                    text-align: center;
                    padding: 20px;
                    background: linear-gradient(135deg, #1a2e1a 0%, #1a1a2e 100%);
                    border-radius: 8px;
                    margin-bottom: 20px;
                    border: 1px solid #00ff88;
                }}
                .json-report-header h1 {{
                    color: #00ff88;
                    font-size: 24px;
                    margin: 0;
                }}
                .json-section {{
                    background: #16213e;
                    border-radius: 8px;
                    padding: 15px 20px;
                    margin: 15px 0;
                    border-left: 4px solid #00ff88;
                }}
                .recon-text {{
                    color: #ffc107;
                    font-size: 16px;
                }}
            </style>
        </head>
        <body>
            <div class="json-report-header">
                <h1>🎯 Attack Surface Report</h1>
            </div>
            <div class="json-section">
                {json_display}
            </div>
        </body>
        </html>
        '''
    return html_code


def render_final_report(domain: str):
    """Render the ZAP Attack Surface Report with raw JSON display inside container."""
    st.markdown("**⚡ ZAP Attack Surface Report**")

    json_display, total_keys, total_items, file_found = _load_attack_surface_report_data(domain)
    html_code = _build_final_report_html(domain, json_display, total_keys, total_items, file_found)

    # Render using components.html() with increased height
    components.html(html_code, height=750, scrolling=True)


def float_chat_button(enabled=True):
    if enabled:
        components.html("""
        <script>
            function styleChatBtn() {
                const doc = window.parent.document;
                
                if (!doc.getElementById('float-btn-style')) {
                    const s = doc.createElement('style');
                    s.id = 'float-btn-style';
                    s.textContent = `
                        @keyframes pulseGlow {
                            0%   { box-shadow: 0 6px 25px rgba(13,110,253,0.5); }
                            50%  { box-shadow: 0 6px 40px rgba(13,110,253,0.8); }
                            100% { box-shadow: 0 6px 25px rgba(13,110,253,0.5); }
                        }
                    `;
                    doc.head.appendChild(s);
                }
                
                const buttons = doc.querySelectorAll('button');
                for (const btn of buttons) {
                    if (btn.textContent.trim() === '💬' && !btn.disabled) {
                        let container = btn;
                        while (container.parentElement) {
                            if (container.parentElement.getAttribute &&
                                container.parentElement.getAttribute('data-testid') === 'stVerticalBlock') {
                                break;
                            }
                            container = container.parentElement;
                        }
                        container.style.cssText = `position: fixed !important; bottom: 30px !important; right: 30px !important; left: auto !important; z-index: 99999 !important; width: 80px !important; height: 80px !important;`;
                        btn.style.cssText = `width: 70px !important; height: 70px !important; min-height: 70px !important; border-radius: 50% !important; background: linear-gradient(135deg, #0d6efd 0%, #0a58ca 100%) !important; border: none !important; font-size: 28px !important; padding: 0 !important; color: white !important; cursor: pointer !important; display: flex !important; align-items: center !important; justify-content: center !important; animation: pulseGlow 2s infinite !important;`;
                        btn.onmouseenter = () => { btn.style.transform = 'scale(1.1)'; };
                        btn.onmouseleave = () => { btn.style.transform = 'scale(1)'; };
                        break;
                    }
                }
            }
            styleChatBtn();
            setTimeout(styleChatBtn, 200);
            setTimeout(styleChatBtn, 600);
            setTimeout(styleChatBtn, 1200);
        </script>
        """, height=0)
    else:
        components.html("""
        <script>
            function styleDisabledBtn() {
                const doc = window.parent.document;
                const buttons = doc.querySelectorAll('button[disabled]');
                for (const btn of buttons) {
                    if (btn.textContent.trim() === '💬') {
                        let container = btn;
                        while (container.parentElement) {
                            if (container.parentElement.getAttribute &&
                                container.parentElement.getAttribute('data-testid') === 'stVerticalBlock') {
                                break;
                            }
                            container = container.parentElement;
                        }
                        container.style.cssText = `position: fixed !important; bottom: 30px !important; right: 30px !important; left: auto !important; z-index: 99999 !important; width: 80px !important; height: 80px !important;`;
                        btn.style.cssText = `width: 70px !important; height: 70px !important; min-height: 70px !important; border-radius: 50% !important; background: linear-gradient(135deg, #6c757d 0%, #495057 100%) !important; border: none !important; font-size: 28px !important; padding: 0 !important; color: white !important; opacity: 0.6 !important; cursor: not-allowed !important;`;
                        break;
                    }
                }
            }
            styleDisabledBtn();
            setTimeout(styleDisabledBtn, 200);
            setTimeout(styleDisabledBtn, 600);
        </script>
        """, height=0)


# ============================================================
# LANDING PAGE
# ============================================================

def render_landing_page():
    st.markdown(LANDING_CSS, unsafe_allow_html=True)
    
    st.markdown("""
    <div style="display: flex; justify-content: space-between; align-items: center; padding: 15px 0; margin-bottom: 20px;">
        <div style="font-size: 28px; font-weight: 700;">
            Deep DAST <span style="font-size: 14px; font-weight: 400; color: gray;">by Deep Algo</span>
        </div>
        <div style="display: flex; gap: 50px; font-size: 16px; font-weight: 600; color: #333;">
            <span>Product</span>
            <span>Pricing</span>
            <span>About Us</span>
        </div>
    </div>
    <hr style="margin: 0 0 30px 0; border: none; border-top: 1px solid #ddd;">
    """, unsafe_allow_html=True)
    
    col1, col2 = st.columns([1.1, 1])
    
    with col1:
        st.markdown('<div class="hero-title">Blazing-Fast DAST for Growing Businesses</div>', unsafe_allow_html=True)
        st.markdown("""
        <div class="hero-text">
        Quickly find and fix the vulnerabilities that put your applications and APIs at risk of attack.
        Enjoy more peace of mind – without investing more of your limited time.
        Thousands of businesses automate application security with Deep DAST.
        </div>
        """, unsafe_allow_html=True)
    
    with col2:
        st.markdown("### Vulnerabilities Over Time")
        months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun"]
        vulnerabilities = [50, 42, 38, 30, 15, 8]
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.plot(months, vulnerabilities, marker="o", linewidth=3, color="#7E3AF2")
        ax.fill_between(range(len(months)), vulnerabilities, alpha=0.2, color="#7E3AF2")
        ax.set_ylim(0, 60)
        ax.spines[['top', 'right']].set_visible(False)
        st.pyplot(fig)
        st.success("✔ Reduced Risk of Attack")
    
    st.markdown("<br><br>", unsafe_allow_html=True)
    st.markdown('<div class="section-label">INDUSTRIES</div>', unsafe_allow_html=True)
    st.markdown('<div class="section-title">Trusted in highly regulated sectors</div>', unsafe_allow_html=True)
    
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.markdown('<div class="industry-card"><div class="industry-title">🏛️ Government</div><div class="industry-text">Continuously meet compliance standards, maintain ATO.</div></div>', unsafe_allow_html=True)
    with col2:
        st.markdown('<div class="industry-card"><div class="industry-title">📡 IT and Telecom</div><div class="industry-text">Scale across environments, integrate into CI/CD workflows, fix real vulnerabilities fast.</div></div>', unsafe_allow_html=True)
    with col3:
        st.markdown('<div class="industry-card"><div class="industry-title">💰 Financial Services</div><div class="industry-text">Innovate safely, accelerate development.</div></div>', unsafe_allow_html=True)
    with col4:
        st.markdown('<div class="industry-card"><div class="industry-title">🏥 Healthcare</div><div class="industry-text">Protect patient data, prove HIPAA compliance with built-in reporting.</div></div>', unsafe_allow_html=True)
    
    st.markdown("<br><br>", unsafe_allow_html=True)
    st.markdown("---")
    
    cta_col1, cta_col2, cta_col3 = st.columns([1, 2, 1])
    with cta_col2:
        st.markdown("""
        <div style="text-align: center; padding: 40px;">
            <h2>Ready to secure your applications?</h2>
            <p style="color: #666; font-size: 18px;">Start scanning for vulnerabilities in minutes.</p>
        </div>
        """, unsafe_allow_html=True)
        col_btn1, col_btn2, col_btn3 = st.columns([1, 1, 1])
        with col_btn2:
            if st.button("🛡️ Start Scanning", key="start_scanning_btn", type="primary", use_container_width=True):
                st.session_state.current_page = 'scanner'
                st.rerun()


# ============================================================
# SCANNER PAGE
# ============================================================

def render_scanner_page():
    st.markdown(SCANNER_CSS, unsafe_allow_html=True)
    
    col_back, col_spacer = st.columns([1, 5])
    with col_back:
        if st.button("← Back to Home", key="back_home_btn"):
            st.session_state.chat_open = False
            st.session_state.is_thinking = False
            st.session_state.pending_message = None
            st.session_state.current_page = 'landing'
            st.rerun()
    
    st.markdown("""
    <div class="main-header">
        <h1>🛡️ DAST Security Scanner</h1>
        <p>Dynamic Application Security Testing Suite</p>
    </div>
    """, unsafe_allow_html=True)
    
    col_url, col_scan, col_rescan, col_stop, col_clear = st.columns([4, 1, 1, 1, 1])
    
    with col_url:
        target_url = st.text_input(
            "Target URL",
            value=st.session_state.target_url,
            placeholder="https://example.com",
            label_visibility="collapsed",
            disabled=st.session_state.scan_running,
            key="url_input"
        )
    with col_scan:
        scan_clicked = st.button("🔍 Scan", type="primary", use_container_width=True, disabled=st.session_state.scan_running)
    with col_rescan:
        rescan_clicked = st.button("🔄 Rescan", use_container_width=True, disabled=st.session_state.scan_running)
    with col_stop:
        stop_clicked = st.button("⏹️ Stop", use_container_width=True, disabled=not st.session_state.scan_running)
    with col_clear:
        clear_clicked = st.button("🗑️ Clear", use_container_width=True, disabled=st.session_state.scan_running)
    
    current_url = target_url.strip() if target_url else ""
    
    if clear_clicked:
        prepare_clear_state(st.session_state)
        st.rerun()
    
    if scan_clicked and current_url:
        st.session_state.scan_results = None
        st.session_state.chat_open = False
        st.session_state.chat_initialized = False
        
        domain = extract_domain(current_url)
        existing = check_existing_reports(domain)
        
        if existing["any_exists"]:
            st.session_state.target_url = current_url
            load_cached_reports(domain)
            st.success(f"✅ Existing reports found for `{domain}`. Showing cached results.")
            st.rerun()
        else:
            st.info(f"ℹ️ No existing reports found for `{domain}`. Starting fresh scan...")
            start_fresh_scan(current_url)
            st.rerun()
    elif scan_clicked and not current_url:
        st.error("⚠️ Please enter a target URL")
    
    if rescan_clicked and current_url:
        prepare_rescan_state(st.session_state)
        start_fresh_scan(current_url)
        st.rerun()
    elif rescan_clicked and not current_url:
        st.error("⚠️ Please enter a target URL")
    
    if stop_clicked:
        stop_scan()
        st.warning("⚠️ Scan stopped by user")
        st.rerun()
    
    # ============================================================
    # LIVE LOG DISPLAY (DURING SCAN)
    # ============================================================
    
    if st.session_state.scan_running:
        scanner = st.session_state.scanner
        scan_state = scanner.get_scan_state()
        process_new_logs()
        
        st.markdown("---")
        
        if scan_state:
            col_info1, col_info2, col_info3 = st.columns(3)
            with col_info1:
                st.markdown(f"**Target:** `{scan_state.target_url}`")
            with col_info2:
                st.markdown(f"**Domain:** `{scan_state.domain}`")
            with col_info3:
                st.markdown(f"**Status:** 🟢 Scanning...")
        
        st.markdown("### 📜 Live Scan Logs")
        
        col_btn1, col_btn2, col_btn3, col_btn4, col_spacer = st.columns([1, 1, 1, 1, 2])
        
        with col_btn1:
            agent_status = scan_state.agent.status if scan_state else ScanStatus.IDLE
            if st.button(f"{get_status_icon(agent_status)} Recon Logs", use_container_width=True,
                         type="primary" if st.session_state.current_log_view == "agent" else "secondary", key="recon_btn"):
                st.session_state.current_log_view = "agent"
                st.rerun()
        
        with col_btn2:
            bot_status = scan_state.bot.status if scan_state else ScanStatus.IDLE
            if st.button(f"{get_status_icon(bot_status)} Bot Logs", use_container_width=True,
                         type="primary" if st.session_state.current_log_view == "bot" else "secondary", key="bot_btn"):
                st.session_state.current_log_view = "bot"
                st.rerun()

        with col_btn3:
            final_status = scan_state.final.status if scan_state else ScanStatus.IDLE
            if st.button(f"{get_status_icon(final_status)} ZAP Logs", use_container_width=True,
                         type="primary" if st.session_state.current_log_view == "final" else "secondary", key="final_btn"):
                st.session_state.current_log_view = "final"
                st.rerun()

        with col_btn4:
            application_status = scan_state.application.status if scan_state else ScanStatus.IDLE
            if st.button(f"{get_status_icon(application_status)} DevTools Logs", use_container_width=True,
                        type="primary" if st.session_state.current_log_view == "application" else "secondary", key="application_btn"):
                st.session_state.current_log_view = "application"
                st.rerun()

        st.markdown("---")
        
        if st.session_state.current_log_view == "agent":
            render_scrollable_logs(st.session_state.agent_logs, "📋 Reconnaissance Logs", agent_status.value)
        elif st.session_state.current_log_view == "bot":
            render_scrollable_logs(st.session_state.bot_logs, "🤖 Bot Detector Logs", bot_status.value)
        elif st.session_state.current_log_view == "final":
            render_scrollable_logs(st.session_state.final_logs, "⚡ ZAP Pipeline Logs", final_status.value)
        elif st.session_state.current_log_view == "application":
            render_scrollable_logs(st.session_state.application_logs, "🛠️ DevTools Logs", application_status.value)
        
        st.button("💬", disabled=True, key="floating_chat_disabled")
        float_chat_button(enabled=False)
        
        if scan_state and scan_state.is_completed():
            st.session_state.scan_running = False
            st.session_state.scan_results = {
                "agent": scan_state.agent.result,
                "bot": scan_state.bot.result,
                "final": scan_state.final.result,
                "agent_status": scan_state.agent.status.value,
                "bot_status": scan_state.bot.status.value,
                "final_status": scan_state.final.status.value,
                "domain": scan_state.domain
            }
            st.session_state.using_cached_reports = False
            st.session_state.show_reports = False
            
            if st.session_state.chat_handler.initialize(scan_state.domain):
                st.session_state.chat_initialized = True
            
            st.success("✅ Scan completed!")
            time.sleep(1)
            st.rerun()
        else:
            time.sleep(0.5)
            st.rerun()
    
    # ============================================================
    # RESULTS DISPLAY (AFTER SCAN OR CACHED)
    # ============================================================
    
    if st.session_state.scan_results and not st.session_state.scan_running:
        st.markdown("---")
        
        results = st.session_state.scan_results
        domain = results.get("domain", st.session_state.current_domain)
        
        if st.session_state.using_cached_reports:
            existing = check_existing_reports(domain)
            st.markdown(f"""
            <div class="existing-reports-banner">
                <h4>✅ Using Cached Reports for `{domain}`</h4>
                <p>📋 Reconnaissance Report: {'✅ Found' if existing['recon_exists'] else '❌ Not found'}</p>
                <p>🛠️ DevTools Analysis: {'✅ Found' if existing['devtools_exists'] else '❌ Not found'}</p>
                <p>🤖 Bot Detector Report: {'✅ Found' if existing['bot_exists'] else '❌ Not found'}</p>
                <p>⚡ ZAP Pipeline Report: {'✅ Found' if existing['final_exists'] else '❌ Not found'}</p>
                <p>🎯 Attack Surfaces: {'✅ Found' if existing['attack_surfaces_exists'] else '❌ Not found'}</p>
                <p>🔬 Recon Attacks: {'✅ Found' if existing['recon_attacks_exists'] else '❌ Not found'}</p>
                <p>⚔️ Attacks: {'✅ Found' if existing['attacks_exists'] else '❌ Not found'}</p>
                <p>🧠 Memory Story: {'✅ Found' if existing['memory_story_exists'] else '❌ Not found'}</p>
                <p style="font-size: 12px; margin-top: 10px; opacity: 0.8;">Click "🔄 Rescan" to run a fresh scan</p>
            </div>
            """, unsafe_allow_html=True)
            
            st.markdown("### 📊 Security Reports")
            
            col_btn1, col_btn2, col_btn3, col_btn4, col_btn5, col_btn6, col_btn7, col_btn8 = st.columns([1, 1, 1, 1, 1, 1, 1, 1])

            
            with col_btn1:
                if st.button("📋 Recon Report", use_container_width=True,
                             type="primary" if st.session_state.current_report_view == "agent" else "secondary",
                             key="cached_recon_report_btn"):
                    st.session_state.current_report_view = "agent"
                    st.rerun()
            
            with col_btn2:
                if st.button("🛠️ DevTools", use_container_width=True,
                             type="primary" if st.session_state.current_report_view == "devtools" else "secondary",
                             key="cached_devtools_btn"):
                    st.session_state.current_report_view = "devtools"
                    st.session_state.current_devtools_view = "application"
                    st.rerun()
            
            with col_btn3:
                if st.button("🤖 Bot Report", use_container_width=True,
                             type="primary" if st.session_state.current_report_view == "bot" else "secondary",
                             key="cached_bot_report_btn"):
                    st.session_state.current_report_view = "bot"
                    st.rerun()

            with col_btn4:
                if st.button("⚡ ZAP Report", use_container_width=True,
                             type="primary" if st.session_state.current_report_view == "final" else "secondary",
                             key="cached_final_report_btn"):
                    st.session_state.current_report_view = "final"
                    st.rerun()
            with col_btn5:
                if st.button("🎯 Attack Surfaces", use_container_width=True,
                             type="primary" if st.session_state.current_report_view == "attack_surfaces" else "secondary",
                             key="cached_attack_surfaces_btn"):
                    st.session_state.current_report_view = "attack_surfaces"
                    st.session_state.current_form_index = 0  # Reset to first form
                    st.rerun()
            with col_btn6:
                if st.button("🔬 Recon Attacks", use_container_width=True,
                             type="primary" if st.session_state.current_report_view == "recon_attacks" else "secondary",
                             key="cached_recon_attacks_btn"):
                    st.session_state.current_report_view = "recon_attacks"
                    st.rerun()
            with col_btn7:
                if st.button("⚔️ Attacks", use_container_width=True,
                             type="primary" if st.session_state.current_report_view == "attacks" else "secondary",
                             key="cached_attacks_btn"):
                    st.session_state.current_report_view = "attacks"
                    st.rerun()
            with col_btn8:
                if st.button("🧠 Memory Story", use_container_width=True,
                             type="primary" if st.session_state.current_report_view == "memory_story" else "secondary",
                             key="cached_memory_story_btn"):
                    st.session_state.current_report_view = "memory_story"
                    st.rerun()

            st.markdown("---")
            
            if st.session_state.current_report_view == "agent":
                render_recon_report(domain)
            elif st.session_state.current_report_view == "devtools":
                render_devtools_analysis(domain)
            elif st.session_state.current_report_view == "bot":
                render_bot_report(domain)
            elif st.session_state.current_report_view == "final":
                render_final_report(domain)
            elif st.session_state.current_report_view == "attack_surfaces":
                render_attack_surfaces(domain)
            elif st.session_state.current_report_view == "recon_attacks":
                render_recon_attacks(domain)
            elif st.session_state.current_report_view == "attacks":
                render_attacks_report(domain)
            elif st.session_state.current_report_view == "memory_story":
                render_memory_story_report(domain)
            else:
                render_final_report(domain)
        
        else:
            st.markdown(f"### 📊 Scan Completed for `{domain}`")
            
            col_btn1, col_btn2, col_btn3, col_btn4, col_btn5, col_btn6, col_btn7, col_btn8, col_btn9 = st.columns([1, 1, 1, 1, 1, 1, 1, 1, 1])

            
            with col_btn1:
                if st.button("📜 Logs", use_container_width=True,
                             type="primary" if not st.session_state.show_reports else "secondary",
                             key="logs_btn"):
                    st.session_state.show_reports = False
                    st.rerun()
            
            with col_btn2:
                if st.button("📋 Recon Report", use_container_width=True,
                             type="primary" if st.session_state.show_reports and st.session_state.current_report_view == "agent" else "secondary",
                             key="recon_report_btn"):
                    st.session_state.show_reports = True
                    st.session_state.current_report_view = "agent"
                    st.rerun()

            with col_btn3:
                if st.button("🛠️ DevTools", use_container_width=True,
                             type="primary" if st.session_state.show_reports and st.session_state.current_report_view == "devtools" else "secondary",
                             key="devtools_btn"):
                    st.session_state.show_reports = True
                    st.session_state.current_report_view = "devtools"
                    st.session_state.current_devtools_view = "application"
                    st.rerun()
            
            with col_btn4:
                if st.button("🤖 Bot Report", use_container_width=True,
                             type="primary" if st.session_state.show_reports and st.session_state.current_report_view == "bot" else "secondary",
                             key="bot_report_btn"):
                    st.session_state.show_reports = True
                    st.session_state.current_report_view = "bot"
                    st.rerun()

            with col_btn5:
                if st.button("⚡ ZAP Report", use_container_width=True,
                             type="primary" if st.session_state.show_reports and st.session_state.current_report_view == "final" else "secondary",
                             key="final_report_btn"):
                    st.session_state.show_reports = True
                    st.session_state.current_report_view = "final"
                    st.rerun()
            with col_btn6:
                if st.button("🎯 Attack Surfaces", use_container_width=True,
                             type="primary" if st.session_state.show_reports and st.session_state.current_report_view == "attack_surfaces" else "secondary",
                             key="attack_surfaces_btn"):
                    st.session_state.show_reports = True
                    st.session_state.current_report_view = "attack_surfaces"
                    st.session_state.current_form_index = 0
                    st.rerun()
            with col_btn7:
                if st.button("🔬 Recon Attacks", use_container_width=True,
                             type="primary" if st.session_state.show_reports and st.session_state.current_report_view == "recon_attacks" else "secondary",
                             key="recon_attacks_btn"):
                    st.session_state.show_reports = True
                    st.session_state.current_report_view = "recon_attacks"
                    st.rerun()
            with col_btn8:
                if st.button("⚔️ Attacks", use_container_width=True,
                             type="primary" if st.session_state.show_reports and st.session_state.current_report_view == "attacks" else "secondary",
                             key="attacks_btn"):
                    st.session_state.show_reports = True
                    st.session_state.current_report_view = "attacks"
                    st.rerun()
            with col_btn9:
                if st.button("🧠 Memory Story", use_container_width=True,
                             type="primary" if st.session_state.show_reports and st.session_state.current_report_view == "memory_story" else "secondary",
                             key="memory_story_btn"):
                    st.session_state.show_reports = True
                    st.session_state.current_report_view = "memory_story"
                    st.rerun()

            st.markdown("---")
            
            if st.session_state.show_reports:
                if st.session_state.current_report_view == "agent":
                    render_recon_report(domain)
                elif st.session_state.current_report_view == "devtools":
                    render_devtools_analysis(domain)
                elif st.session_state.current_report_view == "bot":
                    render_bot_report(domain)
                elif st.session_state.current_report_view == "final":
                    render_final_report(domain)
                elif st.session_state.current_report_view == "attack_surfaces":
                    render_attack_surfaces(domain)
                elif st.session_state.current_report_view == "recon_attacks":
                    render_recon_attacks(domain)
                elif st.session_state.current_report_view == "attacks":
                    render_attacks_report(domain)
                elif st.session_state.current_report_view == "memory_story":
                    render_memory_story_report(domain)
            else:
                col_log_btn1, col_log_btn2, col_log_btn3, col_log_spacer = st.columns([1, 1, 1, 3])
                
                with col_log_btn1:
                    if st.button("📋 Recon Logs", use_container_width=True,
                                 type="primary" if st.session_state.current_log_view == "agent" else "secondary",
                                 key="recon_log_btn"):
                        st.session_state.current_log_view = "agent"
                        st.rerun()
                
                with col_log_btn2:
                    if st.button("🤖 Bot Logs", use_container_width=True,
                                 type="primary" if st.session_state.current_log_view == "bot" else "secondary",
                                 key="bot_log_btn"):
                        st.session_state.current_log_view = "bot"
                        st.rerun()

                with col_log_btn3:
                    if st.button("⚡ ZAP Logs", use_container_width=True,
                                 type="primary" if st.session_state.current_log_view == "final" else "secondary",
                                 key="final_log_btn"):
                        st.session_state.current_log_view = "final"
                        st.rerun()
                
                if st.session_state.current_log_view == "agent":
                    render_scrollable_logs(st.session_state.agent_logs, "📋 Reconnaissance Logs", "completed")
                elif st.session_state.current_log_view == "bot":
                    render_scrollable_logs(st.session_state.bot_logs, "🤖 Bot Detector Logs", "completed")
                else:
                    render_scrollable_logs(st.session_state.final_logs, "⚡ ZAP Pipeline Logs", "completed")
        
        # ============================================================
        # CHAT WINDOW
        # ============================================================
        if st.session_state.chat_open and st.session_state.chat_initialized:
            st.markdown("---")
            st.markdown("### <span style='font-size:1.8rem;'>💬</span> AI Security Assistant", unsafe_allow_html=True)
            
            col_chat_header, col_close = st.columns([6, 1])
            with col_chat_header:
                st.markdown(f"<span style='font-size:1.2rem;'><span style='font-size:1.5rem;'>🔍</span> **Analyzing:** `{st.session_state.current_domain}`</span>", unsafe_allow_html=True)
            with col_close:
                if st.button("✖️ Close", key="close_chat_btn", use_container_width=True):
                    st.session_state.chat_open = False
                    st.session_state.is_thinking = False
                    st.session_state.pending_message = None
                    st.rerun()
            
            chat_container = st.container(height=400)
            with chat_container:
                if not st.session_state.chat_history and not st.session_state.is_thinking:
                    st.markdown("""
                    <div style="text-align:center; padding:40px 20px;">
                        <div style="font-size:3rem; margin-bottom:15px;">👋</div>
                        <div style="font-size:1.8rem; font-weight:bold; margin-bottom:10px; color:#1e3a5f;">Hello!</div>
                        <div style="font-size:1.3rem; color:#4a5568;">Ask me anything about the scan results.</div>
                    </div>
                    """, unsafe_allow_html=True)
                else:
                    for message in st.session_state.chat_history:
                        if message["role"] == "user":
                            st.markdown(
                                f'<div class="chat-user"><span style="font-size:1.8rem; vertical-align:middle; margin-right:10px;">👤</span>{message["content"]}</div>',
                                unsafe_allow_html=True
                            )
                        else:
                            st.markdown(
                                f'<div class="chat-assistant"><span style="font-size:1.8rem; vertical-align:middle; margin-right:10px;">🤖</span>{message["content"]}</div>',
                                unsafe_allow_html=True
                            )
                    
                    if st.session_state.is_thinking:
                        st.markdown("""
                        <div class="chat-thinking">
                            <span class="thinking-emoji">🤖</span>
                            <span style="font-size:1.2rem; font-weight:500;">Thinking</span>
                            <div class="thinking-dots"><span></span><span></span><span></span></div>
                        </div>
                        """, unsafe_allow_html=True)
            
            col_input, col_send = st.columns([5, 1])
            with col_input:
                user_message = st.text_input(
                    "Message",
                    placeholder="Ask about vulnerabilities...",
                    label_visibility="collapsed",
                    key="chat_input",
                    disabled=st.session_state.is_thinking
                )
            with col_send:
                send_btn = st.button("Send", type="primary", use_container_width=True, key="send_msg_btn", disabled=st.session_state.is_thinking)
            
            if send_btn and user_message and not st.session_state.is_thinking:
                st.session_state.chat_history.append({"role": "user", "content": user_message})
                st.session_state.is_thinking = True
                st.session_state.pending_message = user_message
                st.rerun()
            
            if st.session_state.is_thinking and st.session_state.pending_message:
                with st.spinner(""):
                    result = st.session_state.chat_handler.send_message(st.session_state.pending_message, verbose=False)
                answer = result.get("answer", "Sorry, I couldn't process that question.")
                st.session_state.chat_history.append({"role": "assistant", "content": answer})
                st.session_state.is_thinking = False
                st.session_state.pending_message = None
                st.rerun()
        
        if st.session_state.chat_initialized and not st.session_state.chat_open:
            if st.button("💬", key="floating_chat_active", help="Open AI Chat Assistant"):
                st.session_state.chat_open = True
                st.rerun()
            float_chat_button(enabled=True)
        elif not st.session_state.chat_initialized and not st.session_state.chat_open:
            st.button("💬", disabled=True, key="floating_chat_disabled_results")
            float_chat_button(enabled=False)


# ============================================================
# MAIN APP - PAGE ROUTING
# ============================================================

def main():
    if st.session_state.current_page == 'landing':
        render_landing_page()
    elif st.session_state.current_page == 'scanner':
        render_scanner_page()
    else:
        st.session_state.current_page = 'landing'
        render_landing_page()


if __name__ == "__main__":
    main()

