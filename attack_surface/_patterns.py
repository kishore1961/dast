### _patterns.py

IDOR_PATTERNS = [
    r'\bid[s]?\b', r'\buser_?id\b', r'\baccount_?id\b', r'\bprofile_?id\b',
    r'\border_?id\b', r'\binvoice_?id\b', r'\bdoc(?:ument)?_?id\b',
    r'\bfile_?id\b', r'\breport_?id\b', r'\brecord_?id\b', r'\bitem_?id\b',
    r'\bproject_?id\b', r'\btask_?id\b', r'\bticket_?id\b', r'\bmessage_?id\b',
    r'\bcomment_?id\b', r'\bpost_?id\b', r'\bthread_?id\b', r'\bchat_?id\b',
    r'\buid\b', r'\bguid\b', r'\buuid\b', r'\boid\b', r'\bpk\b', r'\bref\b',
    r'\bnum(?:ber)?\b', r'\bcode\b', r'\bkey\b', r'\btoken\b', r'\bhash\b',
]

SSRF_PATTERNS = [
    r'\burl\b', r'\buri\b', r'\bpath\b', r'\bdest(?:ination)?\b', r'\bredirect\b',
    r'\breturn(?:_?url)?\b', r'\bnext\b', r'\bforward\b', r'\bgoto\b', r'\btarget\b',
    r'\blink\b', r'\bsrc\b', r'\bsource\b', r'\bsite\b', r'\bhost\b', r'\bdomain\b',
    r'\bimage_?url\b', r'\bimg_?url\b', r'\bfetch\b', r'\bload\b', r'\bremote\b',
    r'\bexternal\b', r'\bproxy\b', r'\bcallback\b', r'\bwebhook\b', r'\bfeed\b',
    r'\bfile\b', r'\bdocument\b', r'\bdownload\b', r'\bupload\b', r'\bimport\b',
]

AUTH_PATTERNS = [
    r'login', r'signin', r'sign-in', r'logon', r'authenticate',
    r'logout', r'signout', r'sign-out', r'logoff',
    r'register', r'signup', r'sign-up', r'create.?account',
    r'password', r'passwd', r'pwd', r'reset', r'forgot', r'recover',
    r'oauth', r'sso', r'saml', r'openid', r'oidc', r'jwt', r'token',
    r'session', r'auth', r'mfa', r'2fa', r'otp', r'verify', r'confirm',
    r'api.?key', r'access.?token', r'refresh.?token', r'bearer',
]

SENSITIVE_FILE_PATTERNS = [
    r'\.env$', r'\.git/', r'\.svn/', r'\.hg/', r'\.htaccess$', r'\.htpasswd$',
    r'\.aws/', r'credentials', r'\.npmrc$', r'\.dockercfg$',
    r'web\.config$', r'wp-config\.php', r'config\.php', r'settings\.py',
    r'application\.properties', r'application\.yml', r'appsettings\.json',
    r'\.pem$', r'\.key$', r'\.p12$', r'\.pfx$', r'\.cer$', r'\.crt$',
    r'id_rsa', r'id_dsa', r'id_ecdsa', r'id_ed25519',
    r'backup', r'\.bak$', r'\.old$', r'\.orig$', r'\.save$', r'\.swp$',
    r'\.sql$', r'\.dump$', r'\.tar$', r'\.zip$', r'\.rar$', r'\.7z$',
    r'phpinfo', r'info\.php', r'test\.php', r'debug', r'trace',
    r'\.log$', r'error_log', r'access_log', r'debug\.log',
    r'composer\.json', r'package\.json', r'Gemfile', r'requirements\.txt',
    r'Dockerfile', r'docker-compose', r'\.terraform', r'terraform\.tfstate',
]

TECH_PATTERNS = {
    "frameworks": {
        "react": [r"react", r"_reactRoot", r"__REACT"],
        "angular": [r"ng-app", r"ng-controller", r"angular\.module"],
        "vue": [r"vue\.js", r"v-bind", r"v-model", r"__VUE__"],
        "jquery": [r"jquery", r"\$\(document\)", r"\$\(function"],
        "bootstrap": [r"bootstrap\.min", r"bootstrap\.bundle"],
        "django": [r"csrfmiddlewaretoken", r"django"],
        "rails": [r"rails", r"csrf-token", r"authenticity_token"],
        "laravel": [r"laravel", r"_token", r"laravel_session"],
        "spring": [r"spring", r"jsessionid", r"_csrf"],
        "aspnet": [r"__VIEWSTATE", r"__EVENTVALIDATION", r"aspnet"],
        "express": [r"express", r"connect\.sid"],
        "flask": [r"flask", r"werkzeug"],
        "wordpress": [r"wp-content", r"wp-includes", r"wp-json"],
        "drupal": [r"drupal", r"sites/default"],
        "joomla": [r"joomla", r"com_content"],
    },
    "servers": {
        "nginx": [r"nginx"],
        "apache": [r"apache", r"httpd"],
        "iis": [r"microsoft-iis", r"asp\.net"],
        "tomcat": [r"tomcat", r"coyote"],
        "nodejs": [r"node\.js", r"express"],
    },
    "databases": {
        "mysql": [r"mysql"],
        "postgresql": [r"postgresql", r"psycopg"],
        "mongodb": [r"mongodb", r"mongoose"],
        "redis": [r"redis"],
        "elasticsearch": [r"elasticsearch", r"elastic"],
    }
}

SECRET_PATTERNS = [
    (r'(?:api[_-]?key|apikey)["\s:=]+["\']?([a-zA-Z0-9_\-]{20,})["\']?', "api_key"),
    (r'(?:secret|private)[_-]?key["\s:=]+["\']?([a-zA-Z0-9_\-]{20,})["\']?', "secret_key"),
    (r'(?:access[_-]?token)["\s:=]+["\']?([a-zA-Z0-9_\-\.]{20,})["\']?', "access_token"),
    (r'(?:auth[_-]?token)["\s:=]+["\']?([a-zA-Z0-9_\-\.]{20,})["\']?', "auth_token"),
    (r'(?:password|passwd|pwd)["\s:=]+["\']?([^\s"\']{8,})["\']?', "password"),
    (r'(?:bearer)\s+([a-zA-Z0-9_\-\.]{20,})', "bearer_token"),
    (r'(?:aws[_-]?access[_-]?key[_-]?id)["\s:=]+["\']?(AKIA[A-Z0-9]{16})["\']?', "aws_key"),
    (r'(?:aws[_-]?secret[_-]?access[_-]?key)["\s:=]+["\']?([a-zA-Z0-9/+]{40})["\']?', "aws_secret"),
    (r'ghp_[a-zA-Z0-9]{36}', "github_token"),
    (r'glpat-[a-zA-Z0-9\-]{20}', "gitlab_token"),
    (r'sk-[a-zA-Z0-9]{48}', "openai_key"),
    (r'xox[baprs]-[a-zA-Z0-9\-]{10,}', "slack_token"),
    (r'-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----', "private_key"),
    (r'(?:mongodb(?:\+srv)?://)[^\s"\'<>]+', "mongodb_uri"),
    (r'(?:postgres(?:ql)?://)[^\s"\'<>]+', "postgres_uri"),
    (r'(?:mysql://)[^\s"\'<>]+', "mysql_uri"),
    (r'(?:redis://)[^\s"\'<>]+', "redis_uri"),
]

DOM_XSS_SINKS = [
    r'\.innerHTML\s*=', r'\.outerHTML\s*=', r'\.insertAdjacentHTML\s*\(',
    r'document\.write\s*\(', r'document\.writeln\s*\(',
    r'\.src\s*=', r'\.href\s*=', r'\.action\s*=',
    r'eval\s*\(', r'setTimeout\s*\([^,]*[\'"`]', r'setInterval\s*\([^,]*[\'"`]',
    r'new\s+Function\s*\(', r'execScript\s*\(',
    r'\$\s*\(\s*[\'"`]?\s*<', r'\.html\s*\(', r'\.append\s*\(',
    r'\.prepend\s*\(', r'\.after\s*\(', r'\.before\s*\(',
    r'\.replaceWith\s*\(', r'\.wrap\s*\(', r'\.wrapAll\s*\(',
    r'location\s*=', r'location\.href\s*=', r'location\.replace\s*\(',
    r'location\.assign\s*\(', r'window\.open\s*\(',
]

DOM_XSS_SOURCES = [
    r'location\.hash', r'location\.search', r'location\.href',
    r'location\.pathname', r'location\.host', r'location\.hostname',
    r'document\.URL', r'document\.documentURI', r'document\.referrer',
    r'document\.cookie', r'window\.name', r'window\.location',
    r'\.getParameter\s*\(', r'\.get\s*\([\'"`]', r'URLSearchParams',
    r'postMessage', r'addEventListener\s*\(\s*[\'"`]message',
    r'localStorage\.getItem', r'sessionStorage\.getItem',
    r'\.getAttribute\s*\([\'"`](?:href|src|data-)',
]


