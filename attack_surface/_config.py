
## _config.py

import os
import re
import json
import time
import threading
import logging
import base64
import hashlib
from pathlib import Path
from urllib.parse import urljoin, urlparse, parse_qs, unquote, quote
from typing import List, Dict, Set, Union, Tuple, Any
from collections import defaultdict

import requests
from bs4 import BeautifulSoup
from dotenv import load_dotenv

# ── Browser imports ──────────────────────────────────────────────
try:
    from playwright.sync_api import sync_playwright
    BROWSER_ENGINE = "playwright"
except ImportError:
    from patchright.sync_api import sync_playwright
    BROWSER_ENGINE = "patchright"

load_dotenv(override=True)

# ═════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═════════════════════════════════════════════════════════════════

ZAP_API_KEY              = os.getenv("ZAP_API_KEY", "changeme")
ZAP_BASE_URL             = os.getenv("ZAP_URL", "http://127.0.0.1:8080")
TARGET_URL               = os.getenv("TARGET_URL", "http://testfire.net/")
SPIDER_MAX_DURATION      = int(os.getenv("SPIDER_MAX_DURATION", "5"))
AJAX_SPIDER_MAX_DURATION = int(os.getenv("AJAX_SPIDER_MAX_DURATION", "3"))
MAX_ZAP_MESSAGES         = int(os.getenv("MAX_ZAP_MESSAGES", "5000"))
MESSAGE_BATCH_SIZE       = int(os.getenv("MESSAGE_BATCH_SIZE", "300"))
CLEAR_ZAP_SESSION        = os.getenv("CLEAR_ZAP_SESSION", "false").lower() == "true"

# ── Output directory ──
_SCRIPT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_URL_NAME = re.sub(r"[^\w\-.]", "_", urlparse(TARGET_URL).netloc) or "target"
_OUTPUT_DIR = os.path.join(_SCRIPT_DIR, "Output", _URL_NAME)
SURFACES_DIR = os.path.join(_OUTPUT_DIR, "attack_surface")
os.makedirs(SURFACES_DIR, exist_ok=True)

from ._patterns import (                       # noqa: E402  (after path setup)
    IDOR_PATTERNS, SSRF_PATTERNS, AUTH_PATTERNS, SENSITIVE_FILE_PATTERNS,
    TECH_PATTERNS, SECRET_PATTERNS, DOM_XSS_SINKS, DOM_XSS_SOURCES,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("surface_extractor")

