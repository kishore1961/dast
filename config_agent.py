## config_agent.py

import sys

SERVERS = {
    "sqli_error": {
        "command": sys.executable,
        "args": ["server/forms/sqli_error_server.py"],
    },
    "sqli_union": {
        "command": sys.executable,
        "args": ["server/forms/sqli_union_server.py"],
    },
    "sqli_boolean": {
        "command": sys.executable,
        "args": ["server/forms/sqli_boolean_server.py"],
    },
    "sqli_time": {
        "command": sys.executable,
        "args": ["server/forms/sqli_time_server.py"],
    },
    "xss_reflected": {
        "command": sys.executable,
        "args": ["server/params/xss_reflected_server.py"],
    },
    "csrf_form_scanner": {
        "command": sys.executable,
        "args": ["server/forms/csrf_form_server.py"],
    },
    "csrf_params_scanner": {
        "command": sys.executable,
        "args": ["server/params/csrf_get_param_server.py"],
    },
    "csrf_endpoint_scanner": {
        "command": sys.executable,
        "args": ["server/endpoint/csrf_endpoint_server.py"],
    },
    "ssrf_params_scanner": {
        "command": sys.executable,
        "args": ["server/params/ssrf_server.py"],
    },
    "cookie_security": {
        "command": sys.executable,
        "args": ["server/cookies/cookie_Security_server.py"],
    },

}

# ────────────────────────────────────────────────────────
#  Surface Type → Tools Mapping
# ────────────────────────────────────────────────────────
    
# "forms": ["sqli_error", "sqli_union", "sqli_boolean", "sqli_time","csrf_form_scanner"],


SURFACE_TYPE_TOOLS = {
    "forms": ["sqli_boolean"],
    "params": ["xss_reflected","csrf_params_scanner","ssrf_params_scanner"],
    "endpoint" : ["csrf_endpoint_scanner"],
    "cookies" : ["cookie_security"]
}

# ────────────────────────────────────────────────────────
#  Default Surfaces — One Per Type
# ────────────────────────────────────────────────────────

DEFAULT_SURFACES = {
    "forms": {
    "source_url": "https://dast.cf.adapid.link/feedback.jsp",
    "form_index": 2,
    "form_id": "",
    "form_name": "cmt",
    "method": "POST",
    "action": "sendFeedback",
    "action_full": "https://dast.cf.adapid.link/sendFeedback",
    "enctype": "application/x-www-form-urlencoded",
    "params": ["cfile", "name", "email_addr", "subject", "comments"],
    "param_details": [
        {"name": "cfile", "type": "hidden", "required": False, "hidden": True},
        {"name": "name", "type": "text", "required": False},
        {"name": "email_addr", "type": "text", "required": False},
        {"name": "subject", "type": "text", "required": False},
        {"name": "comments", "type": "textarea", "required": False},
    ],
    "original_values": {
        "cfile": "comments.txt",
        "name": "",
        "email_addr": "",
        "subject": "",
        "comments": "",
    },
    "has_file_upload": False,
    "has_hidden_fields": True,
},
    "params": {
        "target_url": "https://dast.cf.adapid.link/search.jsp?query=",
        "method": "GET",
        "params": ["query"],
        "param_details": [{"name": "query", "type": "text", "required": False}],
        "original_values": {"query": ""},
    },
    "cookies" : {
    "target_url": "https://dast.cf.adapid.link",
    "name": "JSESSIONID",
    "sample_value": "57F4209ED004C599DC3638F75E5BBD16",
    "httponly": True,
    "secure": False,
    "samesite": "not set",
    "path": "/",
    "domain": ""
},
    "endpoint" : {
    "url": "https://dast.cf.adapid.link/sendFeedback",
    "method": "POST",
    "content_type": "application/x-www-form-urlencoded",
    "params": [
        "cfile",
        "email_addr",
        "name",
        "subject",
        "submit"
    ],
    "sample_values": {
        "cfile": "comments.txt",
        "name": "ZAP",
        "email_addr": "ZAP",
        "subject": "Zaproxy dolore alias impedit expedita quisquam.",
        "submit": " Submit "
    }
}
}