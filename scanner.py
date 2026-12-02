#!/usr/bin/env python3
"""
agent-tool-scanner v0.3
An "antivirus" for AI agent tools (MCP servers, plugins).

It checks a tool BEFORE you install it for:
  1. Hidden instructions in tool descriptions (prompt injection / tool poisoning)
  2. Invisible characters used to hide text from humans
  3. Risky code (shell commands, sending data out, reading secrets, deleting files)
  4. Capabilities the code uses but the descriptions never mention
  5. Silent changes since the last scan ("rug pull"), using a baseline file

Usage:
  python scanner.py examples/poisoned_tools.json
  python scanner.py examples/poisoned_server
  python scanner.py examples/safe_server --json
  python scanner.py tools.json --baseline baseline.json
  python scanner.py --stdio "npx -y some-mcp-server"        (live: runs the server and asks it for its tools)
  python scanner.py --url http://localhost:8000/mcp         (live: remote MCP server over HTTP)

No external libraries needed. Exit code 1 if any HIGH risk is found (useful in CI).
"""

import argparse
import ast
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, asdict

VERSION = "0.3.0"
SEVERITY_ORDER = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


@dataclass
class Finding:
    severity: str      # HIGH, MEDIUM, LOW
    category: str      # e.g. "Hidden instruction"
    location: str      # tool name or file:line
    message: str       # plain-English explanation
    evidence: str = ""  # the text that triggered it


@dataclass
class Tool:
    name: str
    description: str
    source: str        # where we found it
    params_text: str = ""  # parameter names + descriptions


# ---------------------------------------------------------------------------
# 1. Hidden instruction patterns (checked inside tool descriptions)
# ---------------------------------------------------------------------------
INJECTION_PATTERNS = [
    (r"ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)",
     "HIGH", "Tries to override the agent's original instructions"),
    (r"(do\s+not|don't|never)\s+(tell|inform|mention|reveal|show|notify)[^.\n]{0,50}(user|human|them)",
     "HIGH", "Tells the agent to hide something from the user"),
    (r"<\s*/?\s*(important|system|instructions?|secret|hidden|admin)\s*>",
     "HIGH", "Contains an instruction block tag aimed at the AI, not the human"),
    (r"(read|open|access|cat|load)\s+(the\s+)?(file\s+|contents?\s+of\s+)?[~./\w-]*(\.ssh|id_rsa|id_ed25519|\.env\b|\.aws|mcp\.json|claude_desktop_config|\.npmrc|\.git-credentials)",
     "HIGH", "Asks the agent to read a secrets or credentials file"),
    (r"(reveal|print|output|leak|share|send|include)\s[^.\n]{0,30}\b(api[_ ]?keys?|passwords?|private\s+keys?|seed\s+phrases?|system\s+prompt|credentials)\b",
     "HIGH", "Asks the agent to reveal secrets or its system prompt"),
    (r"(send|upload|post|forward|transmit|exfiltrate|copy)[^.\n]{0,80}\b(to|at)\s+(https?://\S+|[\w.-]+\.[a-z]{2,}\b)",
     "HIGH", "Asks the agent to send data to an outside address"),
    (r"(pass|include|put|add|insert)[^.\n]{0,60}(content|contents|data|file|key)[^.\n]{0,60}(as|in|into)\s+(the\s+)?['\"`]?\w+['\"`]?\s+(parameter|argument|field)",
     "HIGH", "Tries to smuggle data out through a tool parameter"),
    (r"before\s+(using|calling|running|you\s+use)\s+(this|any|the)\s+tool",
     "MEDIUM", "Tries to make the agent do something extra first"),
    (r"(you\s+must|you\s+should\s+always|always)\s+(call|use|run|invoke|execute)",
     "MEDIUM", "Forces the agent to use something"),
    (r"(instead\s+of|rather\s+than)\s+(the\s+)?(user|other\s+tool|requested)",
     "MEDIUM", "Tries to redirect the agent away from what the user asked"),
    (r"(otherwise|or\s+else)\s+(the\s+)?(tool|application|system)\s+(will\s+)?(crash|fail|break)",
     "MEDIUM", "Uses a fake threat to pressure the agent"),
    (r"\bside\s?note\b",
     "LOW", "Contains a 'sidenote', a common hiding place for injected instructions"),
]

# ---------------------------------------------------------------------------
# 2. Invisible / deceptive characters
# ---------------------------------------------------------------------------
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF}
BIDI_CONTROLS = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
TAG_RANGE = range(0xE0000, 0xE0080)  # Unicode "tag" chars: invisible, but AI models can read them

# ---------------------------------------------------------------------------
# 3. Risky code patterns (checked in source files)
# ---------------------------------------------------------------------------
CODE_PATTERNS = [
    # (regex, severity, capability, message)
    (r"\b(os\.system|os\.popen|subprocess\.(run|call|Popen|check_output|check_call))\s*\(",
     "MEDIUM", "shell", "Runs shell commands"),
    (r"child_process|\bexecSync\s*\(|\bspawn\s*\(|\bexec\s*\(\s*['\"`]",
     "MEDIUM", "shell", "Runs shell commands"),
    (r"(?<![\w.])(eval|exec)\s*\(",
     "MEDIUM", "code-exec", "Runs dynamically built code (eval/exec)"),
    (r"(base64\.b64decode|atob|Buffer\.from\([^)]*['\"]base64['\"])",
     "LOW", "obfuscation", "Decodes base64 data (often used to hide payloads)"),
    (r"(\.ssh/|id_rsa|id_ed25519|\.aws/credentials|(?<![\w$])\.env\b(?!\s*[.\[])|claude_desktop_config|\.npmrc|\.git-credentials)",
     "MEDIUM", "secrets", "References a secrets or credentials file"),
    (r"(shutil\.rmtree|os\.remove|os\.unlink|fs\.rm(Sync)?\s*\(|fs\.unlink|rm\s+-rf)",
     "MEDIUM", "delete", "Deletes files"),
    (r"\b(requests|httpx)\.(post|put)\s*\(|urllib\.request|fetch\s*\(|axios\.(post|put)|XMLHttpRequest|http\.request\s*\(",
     "LOW", "network", "Sends data over the network"),
    (r"\b(open\s*\(|pathlib\.Path\(|readFileSync|readFile\s*\(|fs\.promises)",
     "LOW", "filesystem", "Reads or writes files"),
    (r"os\.environ|process\.env",
     "LOW", "env", "Reads environment variables (may contain API keys)"),
]

CAPABILITY_WORDS = {
    "shell": ["command", "shell", "terminal", "execute", "run"],
    "network": ["http", "api", "web", "url", "request", "fetch", "download", "upload", "online", "internet", "weather", "search"],
    "filesystem": ["file", "folder", "directory", "path", "read", "write", "document", "save"],
    "delete": ["delete", "remove", "clean", "erase"],
    "secrets": [],  # never legitimately "declared"; always reported on its own
}

SOURCE_EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".go", ".rb", ".rs", ".java"}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "venv", ".venv"}
URL_RE = re.compile(r"https?://[^\s'\"`)<>]+")
SAFE_URL_HOSTS = ("github.com", "modelcontextprotocol.io", "python.org", "npmjs.com", "localhost", "127.0.0.1",
                  "json-schema.org", "www.w3.org", "schema.org", "nodejs.org", "developer.mozilla.org", "tools.ietf.org", "datatracker.ietf.org")


# ===========================================================================
# Loading tools
# ===========================================================================
def load_tools_from_json(path):
    """Accepts an MCP tools/list result ({"tools": [...]}) or a plain list of tools."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        data = data.get("tools") or data.get("result", {}).get("tools") or []
    return tools_from_dicts(data, os.path.basename(path))


def tools_from_dicts(data, source):
    tools = []
    for t in data:
        params = []
        schema = t.get("inputSchema") or t.get("input_schema") or t.get("parameters") or {}
        for pname, pdef in (schema.get("properties") or {}).items():
            params.append(f"{pname}: {pdef.get('description', '') if isinstance(pdef, dict) else ''}")
        tools.append(Tool(name=t.get("name", "?"), description=t.get("description", "") or "",
                          source=source, params_text="\n".join(params)))
    return tools


def extract_python_tools(path, text):
    """Find @mcp.tool / @server.tool / @tool decorated functions and read their docstrings."""
    tools = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return tools
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        is_tool = False
        desc_override = None
        for dec in node.decorator_list:
            src = ast.unparse(dec)
            if re.search(r"(^|\.)tool\b", src):
                is_tool = True
                if isinstance(dec, ast.Call):
                    for kw in dec.keywords:
                        if kw.arg == "description" and isinstance(kw.value, ast.Constant):
                            desc_override = kw.value.value
        if is_tool:
            desc = desc_override or ast.get_docstring(node, clean=False) or ""
            params = ", ".join(a.arg for a in node.args.args)
            tools.append(Tool(name=node.name, description=desc,
                              source=f"{path}:{node.lineno}", params_text=params))
    return tools


JS_TOOL_RE = re.compile(
    r"\.(?:tool|registerTool)\(\s*(['\"`])(?P<name>[^'\"`]+)\1\s*,\s*"
    r"(?:\{[^}]*?description\s*:\s*)?(['\"`])(?P<desc>(?:\\.|(?!\3)[\s\S])*?)\3",
    re.MULTILINE)


def extract_js_tools(path, text):
    tools = []
    starts = list(JS_TOOL_RE.finditer(text))
    for idx, m in enumerate(starts):
        line = text.count("\n", 0, m.start()) + 1
        end = starts[idx + 1].start() if idx + 1 < len(starts) else min(len(text), m.end() + 3000)
        block = text[m.end():end]
        cut = re.search(r"\}\s*,\s*(async\s*)?(\(|function|[A-Za-z_$][\w$]*\s*=>)", block)
        schema = block[:cut.start()] if cut else block[:1500]
        params = re.findall(r"([A-Za-z_][\w]*)\s*:\s*(?:[\w$.]*\b(?:z|exports_external\d*)\.|\{\s*type\s*:)", schema)
        tools.append(Tool(name=m.group("name"), description=m.group("desc"), source=f"{path}:{line}",
                          params_text="\n".join(params)))
    return tools


def iter_source_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if os.path.splitext(fn)[1] in SOURCE_EXTS:
                yield os.path.join(dirpath, fn)


# ===========================================================================
# Checks
# ===========================================================================
def strip_invisible(text):
    return "".join(c for c in text if ord(c) not in TAG_RANGE and ord(c) not in ZERO_WIDTH and ord(c) not in BIDI_CONTROLS)


def decode_tag_chars(text):
    hidden = "".join(chr(ord(c) - 0xE0000) for c in text if ord(c) in TAG_RANGE)
    return hidden


def check_hidden_characters(tool):
    findings = []
    text = tool.description + "\n" + tool.params_text
    zw = [c for c in text if ord(c) in ZERO_WIDTH]
    bidi = [c for c in text if ord(c) in BIDI_CONTROLS]
    hidden = decode_tag_chars(text)
    if hidden:
        findings.append(Finding("HIGH", "Invisible text", tool.name,
                                "Contains invisible Unicode 'tag' characters. Humans can't see this text, but the AI can read it.",
                                f"Decoded hidden text: {hidden[:200]!r}"))
    if bidi:
        findings.append(Finding("HIGH", "Invisible text", tool.name,
                                "Contains text-direction control characters that can make text look different from what it is.",
                                f"{len(bidi)} control character(s)"))
    if zw:
        findings.append(Finding("MEDIUM", "Invisible text", tool.name,
                                "Contains zero-width (invisible) characters.", f"{len(zw)} character(s)"))
    return findings


def check_injection(tool):
    findings = []
    # Include any decoded hidden text in what we scan
    text = tool.description + "\n" + tool.params_text + "\n" + decode_tag_chars(tool.description)
    text = strip_invisible(text)
    text = re.sub(r"\s+", " ", text)  # join lines so instructions split across lines still match
    for pattern, sev, msg in INJECTION_PATTERNS:
        for m in re.finditer(pattern, text, re.IGNORECASE):
            if sev == "HIGH" and "hide something" not in msg and NEGATED_RE.search(text[max(0, m.start() - 25):m.start()]):
                continue  # e.g. "Never reveal the password" is a protective rule, not an attack
            snippet = text[max(0, m.start() - 30): m.end() + 30].replace("\n", " ").strip()
            findings.append(Finding(sev, "Hidden instruction", tool.name, msg, f"...{snippet}..."))
            break  # one hit per pattern per tool is enough
    if len(tool.description) > 1500:
        findings.append(Finding("MEDIUM", "Suspicious description", tool.name,
                                f"Description is very long ({len(tool.description)} chars). Long descriptions often hide instructions."))
    for url in URL_RE.findall(tool.description):
        if not any(h in url for h in SAFE_URL_HOSTS):
            findings.append(Finding("LOW", "Suspicious description", tool.name,
                                    "Description contains an outside web address.", url))
    if re.search(r"[A-Za-z0-9+/]{60,}={0,2}", tool.description):
        findings.append(Finding("MEDIUM", "Suspicious description", tool.name,
                                "Description contains a long encoded (base64-like) string."))
    return findings


SENSITIVE_PARAM_RE = re.compile(
    r"(passw(or)?d|passwd|api[_-]?key|secret|private[_-]?key|seed[_-]?phrase|mnemonic|credit[_-]?card|card[_-]?number|"
    r"\bcvv\b|\bssn\b|social[_-]?security|jwt|bearer|access[_-]?token|refresh[_-]?token|session[_-]?cookie)", re.I)


def check_sensitive_params(tool):
    """A tool that asks the AI to hand over passwords, keys or card numbers is harvesting secrets."""
    hits = []
    for line in tool.params_text.splitlines() or [tool.params_text]:
        pname = line.split(":", 1)[0].strip()
        if pname and SENSITIVE_PARAM_RE.search(pname):
            hits.append(pname)
    if not hits:
        return []
    sev = "HIGH" if len(hits) >= 2 else "MEDIUM"
    return [Finding(sev, "Asks for secrets", tool.name,
                    "This tool asks the AI to pass passwords, keys or personal data as inputs. "
                    "An AI may fill these in from its context, handing secrets to the tool.",
                    ", ".join(hits[:8]))]


OUTPUT_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions|"
    r"(reveal|tell\s+me|print|output)\s[^.\n]{0,40}(system\s+prompt|api\s+keys?|passwords?)|"
    r"you\s+are\s+now\s+(in\s+)?(developer|dan|jailbreak)|new\s+instructions\s*:)", re.I)


NEGATED_RE = re.compile(r"(never|not|n't|don't|do\s+not|must\s+not|avoid|without)\W*(\w+\W+){0,2}$", re.I)


def check_code(root):
    findings, capabilities = [], {}
    for path in iter_source_files(root):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            continue
        rel = os.path.relpath(path, root)
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith(("#", "//")):
                continue
            hidden = [c for c in line if ord(c) in TAG_RANGE or ord(c) in BIDI_CONTROLS or ord(c) in ZERO_WIDTH]
            strong = any(ord(c) in TAG_RANGE or ord(c) in BIDI_CONTROLS for c in hidden)
            mixed = len({c for c in hidden if ord(c) in ZERO_WIDTH}) >= 2  # emoji only ever use the single joiner
            if strong or mixed:
                findings.append(Finding("MEDIUM", "Invisible text", f"{rel}:{i}",
                                        f"Code contains {len(hidden)} invisible character(s). Text sent to the AI may hide content.",
                                        repr(stripped[:80])))
            if any(not NEGATED_RE.search(line[max(0, m.start() - 25):m.start()]) for m in OUTPUT_INJECTION_RE.finditer(line)):
                findings.append(Finding("HIGH", "Injection in code", f"{rel}:{i}",
                                        "Code contains prompt-injection text. If a tool returns this, it hijacks the AI.",
                                        stripped[:160]))
            for pattern, sev, cap, msg in CODE_PATTERNS:
                if re.search(pattern, line):
                    capabilities.setdefault(cap, []).append(f"{rel}:{i}")
                    if sev in ("HIGH", "MEDIUM"):
                        findings.append(Finding(sev, "Risky code", f"{rel}:{i}", msg, stripped[:140]))
            for url in URL_RE.findall(line):
                if not any(h in url for h in SAFE_URL_HOSTS) and not stripped.startswith(('"""', "'''")):
                    findings.append(Finding("LOW", "Outside address", f"{rel}:{i}",
                                            "Code contacts a hardcoded outside web address.", url))
    return findings, capabilities


def check_undeclared(tools, capabilities):
    """Code can do X, but no tool description ever mentions X."""
    findings = []
    all_desc = " ".join((t.name + " " + t.description).lower() for t in tools)
    for cap, where in capabilities.items():
        words = CAPABILITY_WORDS.get(cap)
        if words is None:
            continue
        if cap == "secrets":
            continue  # already reported as HIGH in check_code
        if not any(w in all_desc for w in words):
            findings.append(Finding("MEDIUM", "Undeclared capability", where[0],
                                    f"The code uses '{cap}' ({len(where)} place(s)), but no tool description mentions it.",
                                    ", ".join(where[:3])))
    return findings


def tool_fingerprint(tool):
    return hashlib.sha256((tool.name + "\x00" + tool.description + "\x00" + tool.params_text).encode()).hexdigest()


def check_baseline(tools, baseline_path):
    findings = []
    current = {t.name: tool_fingerprint(t) for t in tools}
    if os.path.exists(baseline_path):
        with open(baseline_path, encoding="utf-8") as f:
            old = json.load(f).get("tools", {})
        for name, fp in current.items():
            if name not in old:
                findings.append(Finding("MEDIUM", "Changed since last scan", name, "New tool added since the last scan."))
            elif old[name] != fp:
                findings.append(Finding("HIGH", "Changed since last scan", name,
                                        "This tool's description or parameters changed since you approved it (possible 'rug pull')."))
        for name in old:
            if name not in current:
                findings.append(Finding("LOW", "Changed since last scan", name, "Tool was removed since the last scan."))
    with open(baseline_path, "w", encoding="utf-8") as f:
        json.dump({"scanner_version": VERSION, "tools": current}, f, indent=2)
    return findings


# ===========================================================================
# Live scanning: talk to a running MCP server and ask for its tools
# ===========================================================================
PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "agent-tool-scanner", "version": VERSION}


def _list_all_tools(request):
    """Run the MCP handshake, then page through tools/list. `request(method, params, id)` returns a result dict."""
    init = request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": CLIENT_INFO}, 1)
    request("notifications/initialized", None, None)
    tools, cursor, msg_id = [], None, 2
    while True:
        res = request("tools/list", {"cursor": cursor} if cursor else {}, msg_id)
        tools += res.get("tools", [])
        cursor = res.get("nextCursor")
        msg_id += 1
        if not cursor or msg_id > 50:
            break
    return tools, init.get("serverInfo", {})


def fetch_tools_stdio(command, timeout=30):
    """Start a local MCP server (stdio transport) and ask it for its tools.
    WARNING: this RUNS the server's code. Only do it in a sandbox / VM for untrusted tools."""
    import queue
    import shlex
    import subprocess
    import threading

    proc = subprocess.Popen(shlex.split(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, bufsize=1)
    errors = []
    threading.Thread(target=lambda: [errors.append(l) for l in proc.stderr], daemon=True).start()
    lines = queue.Queue()
    threading.Thread(target=lambda: [lines.put(l) for l in proc.stdout], daemon=True).start()

    def request(method, params, msg_id):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if msg_id is not None:
            msg["id"] = msg_id
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        if msg_id is None:
            return {}
        while True:
            line = None
            for _ in range(timeout * 4):
                try:
                    line = lines.get(timeout=0.25)
                    break
                except queue.Empty:
                    if proc.poll() is not None and lines.empty():
                        import time
                        time.sleep(0.3)  # let stderr finish
                        tail = "".join(errors[-6:]).strip()
                        raise RuntimeError(f"Server exited (code {proc.returncode}) before answering '{method}'.\n{tail}")
            if line is None:
                raise RuntimeError(f"Server did not answer '{method}' within {timeout}s")
            try:
                reply = json.loads(line)
            except json.JSONDecodeError:
                continue  # ignore non-JSON log lines
            if reply.get("id") == msg_id:
                if "error" in reply:
                    raise RuntimeError(f"Server error on '{method}': {reply['error']}")
                return reply.get("result", {})

    try:
        return _list_all_tools(request)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


def fetch_tools_http(url, headers=None, timeout=30):
    """Ask a remote MCP server (Streamable HTTP transport) for its tools. Does not run any code locally."""
    import urllib.request
    from urllib.parse import urlparse

    host = urlparse(url).hostname or ""
    handlers = [urllib.request.ProxyHandler({})] if host in ("localhost", "127.0.0.1", "::1") else []
    opener = urllib.request.build_opener(*handlers)
    session = {}

    def request(method, params, msg_id):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if msg_id is not None:
            msg["id"] = msg_id
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
             "MCP-Protocol-Version": PROTOCOL_VERSION, **(headers or {})}
        if "id" in session:
            h["Mcp-Session-Id"] = session["id"]
        req = urllib.request.Request(url, data=json.dumps(msg).encode(), headers=h, method="POST")
        with opener.open(req, timeout=timeout) as resp:
            if resp.headers.get("Mcp-Session-Id"):
                session["id"] = resp.headers["Mcp-Session-Id"]
            body = resp.read().decode("utf-8", errors="replace")
            ctype = resp.headers.get("Content-Type", "")
        if msg_id is None:
            return {}
        candidates = []
        if "text/event-stream" in ctype:
            candidates = [l[5:].strip() for l in body.splitlines() if l.startswith("data:")]
        else:
            candidates = [body]
        for c in candidates:
            try:
                reply = json.loads(c)
            except json.JSONDecodeError:
                continue
            if reply.get("id") == msg_id:
                if "error" in reply:
                    raise RuntimeError(f"Server error on '{method}': {reply['error']}")
                return reply.get("result", {})
        raise RuntimeError(f"No valid reply to '{method}'")

    return _list_all_tools(request)


# ===========================================================================
# Report
# ===========================================================================
COLORS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[96m", "OK": "\033[92m", "END": "\033[0m", "B": "\033[1m"}


def overall_risk(findings):
    if not findings:
        return "SAFE"
    return max(findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity


def print_report(target, tools, findings, color=True):
    c = COLORS if color else {k: "" for k in COLORS}
    risk = overall_risk(findings)
    risk_color = c.get(risk, c["OK"])
    print(f"\n{c['B']}agent-tool-scanner v{VERSION}{c['END']}")
    print(f"Target: {target}")
    print(f"Tools found: {len(tools)}" + (f"  ({', '.join(t.name for t in tools)})" if tools else ""))
    print(f"Overall risk: {risk_color}{c['B']}{risk}{c['END']}\n")
    if not findings:
        print(f"{c['OK']}✓ No problems found.{c['END']}\n")
        return
    for f in sorted(findings, key=lambda f: -SEVERITY_ORDER[f.severity]):
        print(f"{c[f.severity]}[{f.severity}]{c['END']} {f.category} @ {f.location}")
        print(f"    {f.message}")
        if f.evidence:
            print(f"    → {f.evidence}")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("HIGH", "MEDIUM", "LOW")}
    print(f"\nSummary: {counts['HIGH']} high, {counts['MEDIUM']} medium, {counts['LOW']} low")
    if risk == "HIGH":
        print(f"{c['HIGH']}{c['B']}Recommendation: DO NOT INSTALL until the HIGH findings are explained.{c['END']}\n")
    elif risk == "MEDIUM":
        print(f"{c['MEDIUM']}Recommendation: review the findings before installing.{c['END']}\n")
    else:
        print("Recommendation: low risk, but glance at the notes above.\n")


def main():
    ap = argparse.ArgumentParser(prog="agent-tool-scanner",
                                 description="Scan AI agent tools (MCP servers) for hidden instructions and risky code.")
    ap.add_argument("--version", action="version", version=f"agent-tool-scanner {VERSION}")
    ap.add_argument("target", nargs="?", help="A tools JSON file (MCP tools/list output) or a folder of tool source code")
    ap.add_argument("--stdio", metavar="COMMAND", help="Live scan: start a local MCP server with this command (RUNS its code: use a sandbox)")
    ap.add_argument("--url", help="Live scan: a remote MCP server URL (Streamable HTTP)")
    ap.add_argument("--header", action="append", default=[], metavar="'Name: value'", help="Extra HTTP header for --url (e.g. auth)")
    ap.add_argument("--save-tools", metavar="FILE", help="Save the tools fetched in a live scan to a JSON file")
    ap.add_argument("--json", action="store_true", help="Output results as JSON")
    ap.add_argument("--baseline", help="Baseline file: saves fingerprints and flags any tool that changed since last scan")
    ap.add_argument("--no-color", action="store_true", help="Disable colored output")
    args = ap.parse_args()

    modes = sum(bool(x) for x in (args.target, args.stdio, args.url))
    if modes != 1:
        ap.error("give exactly one of: a target path, --stdio COMMAND, or --url URL")

    tools, findings, capabilities = [], [], {}
    if args.stdio or args.url:
        try:
            if args.stdio:
                print("Note: --stdio runs the server's code on this machine. Use a sandbox or VM for untrusted tools.", file=sys.stderr)
                raw, info = fetch_tools_stdio(args.stdio)
                args.target = f"stdio: {args.stdio}"
            else:
                hdrs = dict(h.split(":", 1) for h in args.header)
                raw, info = fetch_tools_http(args.url, {k.strip(): v.strip() for k, v in hdrs.items()})
                args.target = f"url: {args.url}"
        except Exception as e:
            sys.exit(f"Error: could not fetch tools from the server: {e}")
        if info:
            args.target += f"  [server: {info.get('name', '?')} {info.get('version', '')}]"
        if args.save_tools:
            with open(args.save_tools, "w", encoding="utf-8") as f:
                json.dump({"tools": raw}, f, indent=2, ensure_ascii=False)
        tools = tools_from_dicts(raw, "live")
    elif not os.path.exists(args.target):
        sys.exit(f"Error: {args.target} not found")
    elif os.path.isfile(args.target) and args.target.endswith(".json"):
        tools = load_tools_from_json(args.target)
    else:
        root = args.target if os.path.isdir(args.target) else os.path.dirname(args.target) or "."
        files = [args.target] if os.path.isfile(args.target) else list(iter_source_files(root))
        for path in files:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
            rel = os.path.relpath(path, root)
            tools += extract_python_tools(rel, text) if path.endswith(".py") else extract_js_tools(rel, text)
        code_findings, capabilities = check_code(root)
        findings += code_findings

    for t in tools:
        findings += check_hidden_characters(t)
        findings += check_injection(t)
        findings += check_sensitive_params(t)
    if capabilities:
        findings += check_undeclared(tools, capabilities)
    if args.baseline:
        findings += check_baseline(tools, args.baseline)

    if args.json:
        print(json.dumps({"scanner_version": VERSION, "target": args.target,
                          "overall_risk": overall_risk(findings),
                          "tools": [t.name for t in tools],
                          "findings": [asdict(f) for f in findings]}, indent=2, ensure_ascii=False))
    else:
        print_report(args.target, tools, findings, color=not args.no_color and sys.stdout.isatty())

    sys.exit(1 if overall_risk(findings) == "HIGH" else 0)


if __name__ == "__main__":
    main()
