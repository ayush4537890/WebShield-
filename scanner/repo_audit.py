"""SSRF-guarded public GitHub repository .env and API-key leak checker."""

from __future__ import annotations

import ipaddress
import os
import re
import urllib.parse
from typing import Any

import config
from scanner.scoring import map_grade
from scanner.validator import RequestBudget, SafeRequestError, safe_request

ALLOWED_GITHUB_HOSTS = frozenset({'github.com', 'www.github.com'})
ALLOWED_GITHUB_API_HOSTS = frozenset({'api.github.com', 'raw.githubusercontent.com'})

OWNER_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$')
REPO_RE = re.compile(r'^[A-Za-z0-9._-]{1,100}$')
BRANCH_RE = re.compile(r'^[A-Za-z0-9._/-]{1,80}$')

# Layer A: Safe sample files vs sensitive committed config/key/db files
SAFE_ENV_PREFIXES = (
    '.env.example',
    '.env.sample',
    '.env.template',
    '.env.dist',
    '.env.schema',
)
SAFE_TEMPLATE_SUFFIXES = ('.example', '.sample', '.template', '.dist')

SENSITIVE_KEY_EXACT_NAMES = frozenset({
    'id_rsa',
    'id_dsa',
    'id_ecdsa',
    'id_ed25519',
    '.npmrc',
    '.pypirc',
    '.netrc',
    '.htpasswd',
    'serviceaccountkey.json',
    'service-account.json',
    'credentials.json',
    'secrets.json',
    '.flaskenv',
})
SENSITIVE_KEY_EXTENSIONS = ('.pem', '.key', '.p12', '.pfx', '.jks', '.keystore')
SENSITIVE_DB_EXTENSIONS = ('.sqlite', '.sqlite3', '.db')

SKIP_DIRS = (
    'node_modules/',
    '.git/',
    'vendor/',
    'dist/',
    'build/',
    '.venv/',
    'venv/',
    '__pycache__/',
    '.next/',
    '.nuxt/',
)
INSPECTABLE_EXTENSIONS = (
    '.py', '.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs',
    '.json', '.yml', '.yaml', '.toml', '.ini', '.conf', '.cfg',
    '.sh', '.bash', '.zsh', '.php', '.rb', '.go', '.java', '.cs',
    '.env', '.txt', '.md', '.xml', '.properties',
)
SKIP_FILENAMES = frozenset({
    'package-lock.json',
    'yarn.lock',
    'pnpm-lock.yaml',
    'poetry.lock',
    'cargo.lock',
    'composer.lock',
})

# Layer B: Secret signatures
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str, str], ...] = (
    (
        'google_api_key',
        re.compile(r'\b(AIza[0-9A-Za-z_-]{35,45})\b'),
        'Google / Gemini / Firebase API Key',
        'High',
    ),
    (
        'aws_access_key',
        re.compile(r'\b((?:AKIA|ASIA)[0-9A-Z]{16})\b'),
        'AWS Access Key ID',
        'High',
    ),
    (
        'github_token',
        re.compile(r'\b((?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,255})\b'),
        'GitHub Personal Access Token',
        'High',
    ),
    (
        'ai_or_stripe_key',
        re.compile(
            r'\b((?:sk-proj|sk-ant)-[A-Za-z0-9_-]{20,}|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})\b'
        ),
        'OpenAI / Anthropic / Stripe Secret Key',
        'High',
    ),
    (
        'slack_token',
        re.compile(r'\b(xox[baprs]-[0-9A-Za-z-]{10,})\b'),
        'Slack Bot / Workspace Token',
        'High',
    ),
    (
        'private_key_block',
        re.compile(r'(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)'),
        'Embedded Private Key PEM Block',
        'High',
    ),
    (
        'database_uri_password',
        re.compile(
            r'\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://'
            r'[^\s:/?#"\']+:([^\s@/\'"<>{}]{4,})@[^\s/"\']+'
        ),
        'Database URI with Embedded Password',
        'High',
    ),
)

GENERIC_ASSIGNMENT_RE = re.compile(
    r'(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET_KEY|JWT_SECRET|ACCESS_TOKEN|AUTH_SECRET|'
    r'PRIVATE_KEY|DB_PASSWORD|DATABASE_PASSWORD|GEMINI_API_KEY|OPENAI_API_KEY|'
    r'STRIPE_SECRET|CLIENT_SECRET))\b\s*[:=]\s*["\']([^"\'\r\n]{8,160})["\']'
)

ENV_LOOKUP_HINTS = (
    'os.environ',
    'os.getenv',
    'process.env',
    'getenv(',
    'env::var',
    'system.getenv',
    'import.meta.env',
)
PLACEHOLDER_TOKENS = (
    'your_',
    'your-',
    '<your',
    'example',
    'changeme',
    'change_me',
    'placeholder',
    'replace_me',
    'replace-with',
    'insert_',
    'dummy',
    'sample_key',
    'xxxx',
    'todo',
)


def mask_secret(raw_value: str) -> str:
    """Redact a matched credential so full secrets are never stored or rendered."""
    val = str(raw_value or '').strip().strip('"').strip("'")
    if not val:
        return '****'
    if len(val) <= 8:
        return '*' * len(val)
    if len(val) <= 14:
        return f'{val[:2]}****{val[-2:]}'
    return f'{val[:4]}****...{val[-4:]}'


def _is_placeholder_or_env_lookup(line_text: str, candidate_value: str) -> bool:
    """Return True when a line reads an env var or uses an obvious placeholder value."""
    low_line = line_text.lower()
    if any(hint in low_line for hint in ENV_LOOKUP_HINTS):
        return True

    val = candidate_value.strip()
    low_val = val.lower()
    if not val or val.startswith(('$', '{', '<')) or '}}' in val:
        return True
    if any(tok in low_val for tok in PLACEHOLDER_TOKENS):
        return True
    if len(set(low_val)) <= 2:
        return True
    return False


def parse_github_repo_url(raw_url: str) -> tuple[bool, dict[str, str], str]:
    """Strictly validate and normalize public https://github.com/<owner>/<repo> URLs."""
    text = (raw_url or '').strip()
    if not text:
        return False, {}, 'Please enter a public GitHub repository URL (https://github.com/owner/repo).'

    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError:
        return False, {}, 'The provided GitHub URL has invalid syntax.'

    if parsed.scheme.lower() != 'https':
        return False, {}, 'Only https://github.com/<owner>/<repo> URLs are permitted.'

    if parsed.username is not None or parsed.password is not None or '@' in parsed.netloc:
        return False, {}, 'URLs containing embedded credentials are not permitted.'

    host = (parsed.hostname or '').lower()
    if not host or host not in ALLOWED_GITHUB_HOSTS:
        return False, {}, 'Only public github.com repositories are supported here.'

    try:
        if parsed.port is not None:
            return False, {}, 'Custom port numbers are not allowed for GitHub repository checks.'
    except ValueError:
        return False, {}, 'Invalid port specified in repository URL.'

    try:
        ipaddress.ip_address(host)
        return False, {}, 'Direct IP addresses are blocked by SSRF policy.'
    except ValueError:
        pass

    raw_path = parsed.path or ''
    if '..' in raw_path or '\\' in raw_path:
        return False, {}, 'Path traversal segments are not permitted.'

    parts = [seg for seg in raw_path.split('/') if seg]
    if len(parts) < 2:
        return False, {}, 'URL must include both owner and repository name (https://github.com/owner/repo).'

    owner = parts[0]
    repo = parts[1][:-4] if parts[1].endswith('.git') else parts[1]

    if not OWNER_RE.match(owner) or not REPO_RE.match(repo) or repo in ('.', '..'):
        return False, {}, 'Invalid GitHub owner or repository name format.'

    requested_branch = ''
    if len(parts) >= 4 and parts[2] == 'tree':
        branch_candidate = '/'.join(parts[3:])
        if BRANCH_RE.match(branch_candidate) and '..' not in branch_candidate:
            requested_branch = branch_candidate

    normalized_url = f'https://github.com/{owner}/{repo}'
    return True, {
        'owner': owner,
        'repo': repo,
        'requested_branch': requested_branch,
        'normalized_url': normalized_url,
    }, ''


def _github_safe_request(
    url: str,
    budget: RequestBudget,
    *,
    is_api: bool = False,
) -> Any:
    """Fetch from api.github.com or raw.githubusercontent.com using SSRF & allowlist guards."""
    current_url = url
    headers = {
        'User-Agent': config.USER_AGENT,
        'Accept': 'application/vnd.github+json' if is_api else 'text/plain; charset=utf-8',
    }
    if config.GITHUB_TOKEN:
        headers['Authorization'] = f'Bearer {config.GITHUB_TOKEN}'

    for hop in range(config.MAX_REDIRECTS + 1):
        parsed = urllib.parse.urlsplit(current_url)
        host = (parsed.hostname or '').lower()
        if parsed.scheme.lower() != 'https' or host not in ALLOWED_GITHUB_API_HOSTS or parsed.port is not None:
            raise SafeRequestError(f'Blocked redirect or fetch outside GitHub allowlist: {host}')

        resp = safe_request(
            'GET',
            current_url,
            budget,
            allow_localhost=False,
            follow_redirects=False,
            headers=headers,
        )
        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get('Location') or ''
            if not location or hop >= config.MAX_REDIRECTS:
                raise SafeRequestError('GitHub returned too many redirects.')
            current_url = urllib.parse.urljoin(current_url, location)
            continue
        return resp

    raise SafeRequestError('GitHub request aborted after redirect limit.')


def _classify_tree_path(path: str) -> dict[str, str] | None:
    """Return finding metadata if a committed file path poses a secret or config leak risk."""
    low_path = path.lower()
    base = os.path.basename(low_path)

    if base in SAFE_ENV_PREFIXES or base.endswith(SAFE_TEMPLATE_SUFFIXES):
        return None

    if base == '.env' or base.startswith('.env.'):
        return {
            'path': path,
            'category': 'Committed .env Environment File',
            'severity': 'High',
            'deduction': '40',
            'reason': 'Environment file committed to repository; may expose API keys or passwords.',
        }

    if (
        base in SENSITIVE_KEY_EXACT_NAMES
        or base.endswith(SENSITIVE_KEY_EXTENSIONS)
        or base.startswith('client_secret')
        or 'firebase-adminsdk' in base
    ):
        return {
            'path': path,
            'category': 'Committed Private Key / Credential Artifact',
            'severity': 'High',
            'deduction': '40',
            'reason': 'Private key, certificate key, or service-account credential file stored in Git.',
        }

    if base.endswith(SENSITIVE_DB_EXTENSIONS):
        return {
            'path': path,
            'category': 'Committed Local Database Snapshot',
            'severity': 'Medium',
            'deduction': '25',
            'reason': 'Local SQLite database file committed to repository; may retain user records.',
        }

    return None


def _file_priority_score(path: str) -> int | None:
    """Rank repository files for Layer B inspection; return None for skipped/binary files."""
    low = path.lower()
    base = os.path.basename(low)

    if base in SKIP_FILENAMES or base.endswith('.min.js') or base.endswith('.min.css'):
        return None
    if any(low.startswith(d) or f'/{d}' in low for d in SKIP_DIRS):
        return None
    if base in SAFE_ENV_PREFIXES or base.endswith(SAFE_TEMPLATE_SUFFIXES):
        return None
    if not (base == '.env' or base.startswith('.env.') or any(low.endswith(ext) for ext in INSPECTABLE_EXTENSIONS)):
        return None

    if base == '.env' or base.startswith('.env.'):
        return 1
    if any(tok in base for tok in ('config', 'setting', 'secret', 'firebase', 'supabase', 'flaskenv')):
        return 2
    if base in ('app.py', 'main.py', 'server.js', 'index.js', 'index.ts', 'server.ts', 'app.js', 'docker-compose.yml', 'docker-compose.yaml', 'package.json'):
        return 3
    if low == 'readme.md':
        return 4
    if '/' not in low:
        return 5
    return 6


def scan_text_for_secrets(path: str, content: str) -> list[dict[str, Any]]:
    """Scan file contents for leaked credentials and return strictly masked findings."""
    findings: list[dict[str, Any]] = []
    seen_lines: set[tuple[int, str]] = set()
    low_base = os.path.basename(path.lower())
    is_env_file = low_base == '.env' or low_base.startswith('.env.')

    for line_no, raw_line in enumerate((content or '').splitlines(), start=1):
        line = raw_line[:500]
        redacted_line = line.strip()

        matched_line = False
        for sig_id, pattern, label, severity in SECRET_PATTERNS:
            for m in pattern.finditer(line):
                secret_raw = m.group(1)
                if _is_placeholder_or_env_lookup(line, secret_raw):
                    continue
                if (line_no, sig_id) in seen_lines:
                    continue
                seen_lines.add((line_no, sig_id))
                masked = mask_secret(secret_raw)
                redacted_line = redacted_line.replace(secret_raw, masked)
                findings.append({
                    'path': path,
                    'line': line_no,
                    'rule': label,
                    'severity': severity,
                    'masked_value': masked,
                    'preview': redacted_line[:140],
                })
                matched_line = True

        if not matched_line:
            gen_match = GENERIC_ASSIGNMENT_RE.search(line)
            if gen_match:
                key_name, secret_val = gen_match.group(1), gen_match.group(2)
                if not _is_placeholder_or_env_lookup(line, secret_val):
                    masked = mask_secret(secret_val)
                    redacted_line = redacted_line.replace(secret_val, masked)
                    findings.append({
                        'path': path,
                        'line': line_no,
                        'rule': f'Hardcoded {key_name} Literal',
                        'severity': 'High',
                        'masked_value': masked,
                        'preview': redacted_line[:140],
                    })
                    matched_line = True

        if not matched_line and is_env_file and '=' in line and not line.lstrip().startswith('#'):
            env_key, env_val = line.split('=', 1)
            env_key = env_key.strip()
            env_val_clean = env_val.strip().strip('"').strip("'")
            if (
                re.match(r'^[A-Z][A-Z0-9_]{2,40}$', env_key)
                and any(tok in env_key for tok in ('KEY', 'SECRET', 'TOKEN', 'PASS', 'PWD', 'URI', 'URL'))
                and len(env_val_clean) >= 6
                and not _is_placeholder_or_env_lookup(line, env_val_clean)
            ):
                masked = mask_secret(env_val_clean)
                findings.append({
                    'path': path,
                    'line': line_no,
                    'rule': f'.env Exposed Variable ({env_key})',
                    'severity': 'High',
                    'masked_value': masked,
                    'preview': f'{env_key}={masked}',
                })

    return findings


def _check_gitignore_ignores_env(gitignore_text: str | None) -> bool:
    """Return True if .gitignore explicitly ignores .env files."""
    if not gitignore_text:
        return False
    for raw_line in gitignore_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        cleaned = line.lstrip('/').rstrip('/')
        if cleaned in {'.env', '.env*', '*.env', '.env.*', '.env.local'}:
            return True
    return False


def _build_repo_ai_prompt(report: dict[str, Any]) -> str:
    """Build a secret-free copyable prompt for Cursor / ChatGPT / Claude / Antigravity."""
    repo_url = report.get('repo_url', '')
    score = report.get('score', 0)
    grade = report.get('grade', 'F')
    exposed = report.get('exposed_files', [])
    secrets = report.get('secret_matches', [])
    gitignore_ok = report.get('gitignore_ok', False)

    lines = [
        'I scanned my public GitHub repository with WebShield Repo Secret Checker and need help securing leaked config/API keys safely.',
        f'Repository: {repo_url}',
        f'Current Repo Security Score: {score}/100 (Grade {grade})',
        '',
        'Issues detected (all values masked):',
    ]
    if exposed:
        lines.append('- Sensitive files committed in repo: ' + ', '.join(item['path'] for item in exposed[:6]))
    if secrets:
        for s in secrets[:6]:
            lines.append(f"- {s['path']} line {s['line']}: {s['rule']} ({s['masked_value']})")
    if not gitignore_ok:
        lines.append('- .gitignore does not ignore .env files.')

    if not exposed and not secrets and gitignore_ok:
        lines.append('- No exposed secrets detected in scanned files.')

    lines.extend([
        '',
        'Please do the following step by step:',
        '1. Remind me which API keys/credentials must be revoked and rotated immediately.',
        '2. Update .gitignore to ignore .env, .env.*, *.pem, *.key, and local SQLite DB files.',
        '3. Replace any hardcoded keys with os.environ.get(...) / process.env.* lookups.',
        '4. Generate a safe .env.example template with placeholder values only.',
    ])
    return '\n'.join(lines)


def evaluate_repo_files(
    *,
    repo_url: str,
    owner: str,
    repo: str,
    branch: str,
    tree_paths: list[str],
    gitignore_text: str | None,
    inspected_files: dict[str, str],
    is_demo: bool = False,
    files_truncated: bool = False,
) -> dict[str, Any]:
    """Score and structure Layer A (tree/.gitignore) + Layer B (code/config) findings."""
    exposed_files: list[dict[str, str]] = []
    for path in tree_paths:
        flagged = _classify_tree_path(path)
        if flagged:
            exposed_files.append(flagged)

    has_gitignore = '.gitignore' in tree_paths or gitignore_text is not None
    gitignore_ok = _check_gitignore_ignores_env(gitignore_text)

    secret_matches: list[dict[str, Any]] = []
    for path, content in inspected_files.items():
        secret_matches.extend(scan_text_for_secrets(path, content))

    deductions = 0
    for item in exposed_files:
        deductions += int(item.get('deduction', 40))
    deductions += len(secret_matches) * 25
    if not gitignore_ok:
        deductions += 10

    score = max(0, min(100, 100 - deductions))
    grade = map_grade(score)

    if score >= 90:
        verdict_headline = 'Clean repository hygiene — no exposed .env files or active API tokens found.'
        plain_risk = 'Public code visitors and automated GitHub scraper bots did not find live secrets in the inspected files.'
    elif score >= 70:
        verdict_headline = 'Minor repository hygiene gap detected.'
        plain_risk = 'Missing .gitignore protections or leftover config artifacts could let a future commit expose private keys.'
    else:
        verdict_headline = 'Exposed secrets or .env files detected in public repository.'
        plain_risk = (
            'Automated scraper bots continuously scan public GitHub repos within seconds of a push. '
            'Exposed .env files or API keys allow attackers to steal cloud quota, bill charges to your account, or access your database.'
        )

    remediation_steps = [
        'Revoke and rotate every exposed API key, token, or password inside its provider dashboard (Google Cloud, OpenAI, Stripe, GitHub) immediately — deleting a file in a later commit does not erase old Git history.',
        'Add .env, .env.*, *.pem, *.key, and *.db patterns to your root .gitignore file.',
        'Untrack exposed files with git rm --cached .env and purge committed secrets from Git history (e.g., git filter-repo).',
        'Load secrets strictly from runtime environment variables (os.environ.get(...) or process.env.*) and commit only a placeholder .env.example template.',
    ]

    report: dict[str, Any] = {
        'repo_url': repo_url,
        'owner': owner,
        'repo': repo,
        'branch': branch,
        'is_demo': is_demo,
        'score': score,
        'grade': grade,
        'tree_file_count': len(tree_paths),
        'inspected_file_count': len(inspected_files),
        'max_inspect_files': config.REPO_AUDIT_MAX_FILES,
        'files_truncated': files_truncated,
        'has_gitignore': has_gitignore,
        'gitignore_ok': gitignore_ok,
        'exposed_files': exposed_files,
        'secret_matches': secret_matches,
        'verdict_headline': verdict_headline,
        'plain_risk': plain_risk,
        'remediation_steps': remediation_steps,
    }
    report['ai_prompt'] = _build_repo_ai_prompt(report)
    return report


def run_demo_repo_audit(variant: str) -> dict[str, Any]:
    """Run an offline synthetic GitHub repository audit ('weak' or 'secure')."""
    if variant == 'secure':
        return evaluate_repo_files(
            repo_url='https://github.com/webshield-demo/hardened-flask-starter',
            owner='webshield-demo',
            repo='hardened-flask-starter',
            branch='main',
            tree_paths=[
                '.gitignore',
                '.env.example',
                'README.md',
                'requirements.txt',
                'app.py',
                'config.py',
            ],
            gitignore_text='.venv/\n__pycache__/\n.env\n.env.*\n!.env.example\n*.pem\n*.key\n*.db\n',
            inspected_files={
                '.env.example': 'GEMINI_API_KEY=your_api_key_here\nSECRET_KEY=changeme\n',
                'config.py': "import os\nAPI_KEY = os.environ.get('GEMINI_API_KEY', '')\n",
                'app.py': "from flask import Flask\nimport config\napp = Flask(__name__)\n",
            },
            is_demo=True,
        )

    # Assemble synthetic demo tokens dynamically so static source files never hold active-looking tokens
    synthetic_google_key = 'AIza' + 'SyDemoTest98' + 'K' * 25
    synthetic_db_pw = 'SuperSecretDemo' + 'Pass99'
    return evaluate_repo_files(
        repo_url='https://github.com/webshield-demo/leaked-ai-starter',
        owner='webshield-demo',
        repo='leaked-ai-starter',
        branch='main',
        tree_paths=[
            '.env',
            'README.md',
            'requirements.txt',
            'app.py',
            'config.py',
            'certs/server.key',
        ],
        gitignore_text=None,
        inspected_files={
            '.env': f'GEMINI_API_KEY={synthetic_google_key}\nDB_PASSWORD={synthetic_db_pw}\n',
            'config.py': f'API_KEY = "{synthetic_google_key}"\nDATABASE_URL = "postgres://admin:{synthetic_db_pw}@db.example.internal:5432/app"\n',
            'app.py': 'from flask import Flask\nimport config\napp = Flask(__name__)\n',
        },
        is_demo=True,
    )


def audit_github_repo(raw_url: str) -> tuple[bool, dict[str, Any] | None, str]:
    """Fetch public GitHub metadata, tree, and top priority text files via SSRF-safe requests."""
    ok, parsed_meta, err = parse_github_repo_url(raw_url)
    if not ok:
        return False, None, err

    owner = parsed_meta['owner']
    repo = parsed_meta['repo']
    normalized_url = parsed_meta['normalized_url']
    budget = RequestBudget(max_requests=max(config.MAX_REQUESTS_PER_SCAN, 20))

    try:
        meta_resp = _github_safe_request(
            f'https://api.github.com/repos/{owner}/{repo}',
            budget,
            is_api=True,
        )
    except SafeRequestError as exc:
        return False, None, f'Could not reach GitHub API safely: {exc}'

    if meta_resp.status_code == 404:
        return False, None, f'Repository "{owner}/{repo}" was not found or is private (only public repos can be scanned).'
    if meta_resp.status_code == 403 and meta_resp.headers.get('X-RateLimit-Remaining') == '0':
        return False, None, 'GitHub unauthenticated API rate limit reached (60/hr). Try offline repo demos or retry later.'
    if meta_resp.status_code >= 400:
        return False, None, f'GitHub returned HTTP {meta_resp.status_code} when inspecting "{owner}/{repo}".'

    try:
        repo_meta = meta_resp.json()
    except (ValueError, TypeError):
        return False, None, 'GitHub returned unreadable repository metadata.'

    branch = parsed_meta['requested_branch'] or str(repo_meta.get('default_branch') or 'main')
    encoded_branch = urllib.parse.quote(branch, safe='/')

    try:
        tree_resp = _github_safe_request(
            f'https://api.github.com/repos/{owner}/{repo}/git/trees/{encoded_branch}?recursive=1',
            budget,
            is_api=True,
        )
    except SafeRequestError as exc:
        return False, None, f'Could not fetch repository file tree: {exc}'

    if tree_resp.status_code == 404:
        return False, None, f'Branch "{branch}" does not exist or repository is empty.'
    if tree_resp.status_code == 403 and tree_resp.headers.get('X-RateLimit-Remaining') == '0':
        return False, None, 'GitHub unauthenticated API rate limit reached (60/hr). Try offline repo demos or retry later.'
    if tree_resp.status_code >= 400:
        return False, None, f'GitHub file tree query returned HTTP {tree_resp.status_code}.'

    try:
        tree_payload = tree_resp.json()
    except (ValueError, TypeError):
        return False, None, 'GitHub returned unreadable file tree JSON.'

    blobs = [
        item for item in (tree_payload.get('tree') or [])
        if isinstance(item, dict) and item.get('type') == 'blob' and item.get('path')
    ]
    tree_paths = [str(item['path']) for item in blobs]
    files_truncated = bool(tree_payload.get('truncated', False))

    gitignore_text: str | None = None
    if '.gitignore' in tree_paths:
        try:
            gi_url = f'https://raw.githubusercontent.com/{owner}/{repo}/{encoded_branch}/.gitignore'
            gi_resp = _github_safe_request(gi_url, budget, is_api=False)
            if gi_resp.status_code == 200:
                gitignore_text = gi_resp.text
        except SafeRequestError:
            gitignore_text = None

    candidates: list[tuple[int, int, str]] = []
    for item in blobs:
        path = str(item['path'])
        size = int(item.get('size') or 0)
        if size > config.REPO_AUDIT_MAX_FILE_BYTES:
            continue
        prio = _file_priority_score(path)
        if prio is not None:
            candidates.append((prio, len(path), path))

    candidates.sort()
    selected_paths = [path for _, _, path in candidates[:config.REPO_AUDIT_MAX_FILES]]

    inspected_files: dict[str, str] = {}
    for path in selected_paths:
        if budget.remaining <= 0:
            break
        encoded_path = urllib.parse.quote(path, safe='/')
        raw_file_url = f'https://raw.githubusercontent.com/{owner}/{repo}/{encoded_branch}/{encoded_path}'
        try:
            file_resp = _github_safe_request(raw_file_url, budget, is_api=False)
            if file_resp.status_code == 200 and '\x00' not in (file_resp.text or ''):
                inspected_files[path] = file_resp.text[:config.REPO_AUDIT_MAX_FILE_BYTES]
        except SafeRequestError:
            continue

    report = evaluate_repo_files(
        repo_url=normalized_url,
        owner=owner,
        repo=repo,
        branch=branch,
        tree_paths=tree_paths,
        gitignore_text=gitignore_text,
        inspected_files=inspected_files,
        is_demo=False,
        files_truncated=files_truncated or (len(candidates) > len(selected_paths)),
    )
    return True, report, ''
