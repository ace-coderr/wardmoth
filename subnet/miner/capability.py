"""Capability-level static analysis of a package's JavaScript (detector v2).

The code is parsed into syntax trees and read; nothing is installed, imported or run. The result
is a set of yes/no capabilities and, more usefully, how they combine:

* where sensitive data comes from (the whole environment, secret-named variables, files under
  the home directory, the machine's identity) and whether it reaches a network call;
* whether anything decoded or downloaded reaches ``eval``, ``Function``, ``require`` or a shell;
* which of this happens in files an install hook runs.

Strings built from pieces (base64, character codes, concatenation) are folded back together
before they are looked at. The analysis is deliberately simple: names are tracked per file,
not per scope, and it follows relative ``require`` edges only. Package code is hostile input, so
every walk is iterative and bounded.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import posixpath
import re
from typing import Iterable, Optional

import tree_sitter_javascript
from tree_sitter import Language, Parser

JS = Language(tree_sitter_javascript.language())

MAX_FILE = 512 * 1024
MAX_TOTAL = 3 * 1024 * 1024
MAX_FILES = 300
MAX_NODES = 250_000          # per file
MAX_SUBTREE = 1_500          # nodes looked at to decide what one expression carries
SCRIPT_EXTS = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx")

PLAIN = ["k_net", "k_env_bulk", "k_env_secret", "k_sensitive_read", "k_host_info", "k_spawn", "k_dyn_eval",
         "k_dyn_require", "k_decode", "k_obfuscated", "k_persist", "k_shell_download", "k_ip_endpoint",
         "k_collector", "k_url_endpoint", "k_clipboard_wallet"]
COMBOS = ["x_flow_data", "x_flow_secret", "x_source_and_net", "x_decoded_exec", "x_remote_exec",
          "x_hook_net", "x_hook_source", "x_hook_spawn", "x_hook_eval", "x_hook_shell_download", "x_hook_flow"]
CAPABILITIES = PLAIN + COMBOS

DESCRIBE = {
    "k_net": "opens network connections",
    "k_env_bulk": "takes the whole environment as a value",
    "k_env_secret": "reads secret-named environment variables",
    "k_sensitive_read": "reads credential, key or wallet paths",
    "k_host_info": "collects the machine's identity",
    "k_spawn": "starts other processes",
    "k_dyn_eval": "evaluates code that is not a constant",
    "k_dyn_require": "loads a module chosen at run time",
    "k_decode": "decodes hidden text at run time",
    "k_obfuscated": "builds a module name, command or address from encoded pieces",
    "k_persist": "writes a start-up entry that survives the install",
    "k_shell_download": "downloads with a shell command and runs or saves it",
    "k_ip_endpoint": "talks to a bare IP address",
    "k_collector": "talks to a request-collection service",
    "k_url_endpoint": "has a hard-coded endpoint",
    "k_clipboard_wallet": "reads or rewrites the clipboard around wallet addresses",
    "x_flow_data": "data from the environment, files or machine identity reaches a network call",
    "x_flow_secret": "a secret-named variable reaches a network call",
    "x_source_and_net": "one file both collects sensitive data and uses the network",
    "x_decoded_exec": "decoded text is executed",
    "x_remote_exec": "downloaded text is executed",
    "x_hook_net": "an install hook reaches the network",
    "x_hook_source": "an install hook collects sensitive data",
    "x_hook_spawn": "an install hook starts processes",
    "x_hook_eval": "an install hook evaluates code",
    "x_hook_shell_download": "an install hook downloads through a shell",
    "x_hook_flow": "an install hook sends collected data out",
}

# Starting weights (log-odds added when a capability is present), written from how install-time
# malware works in general. Training adjusts them; it can never make a capability lower the score,
# so a behaviour that no training family shows still counts.
PRIOR = {
    "k_net": 0.1, "k_env_bulk": 1.0, "k_env_secret": 0.3, "k_sensitive_read": 1.5, "k_host_info": 0.5,
    "k_spawn": 0.1, "k_dyn_eval": 0.8, "k_dyn_require": 0.3, "k_decode": 0.2, "k_obfuscated": 1.5,
    "k_persist": 2.0, "k_shell_download": 2.0, "k_ip_endpoint": 1.0, "k_collector": 2.0, "k_url_endpoint": 0.0,
    "k_clipboard_wallet": 2.0, "x_flow_data": 2.5, "x_flow_secret": 0.8, "x_source_and_net": 1.0,
    "x_decoded_exec": 2.0, "x_remote_exec": 2.0, "x_hook_net": 1.5, "x_hook_source": 1.0, "x_hook_spawn": 0.3,
    "x_hook_eval": 1.0, "x_hook_shell_download": 1.5, "x_hook_flow": 2.0,
}

NET_CALL = re.compile(
    r"^(?:fetch|XMLHttpRequest|WebSocket|ws|request|got|node-fetch|cross-fetch|isomorphic-fetch|phin|"
    r"(?:https?|http2)\.(?:request|get|connect)|(?:net|tls)\.(?:connect|createConnection|Socket)|"
    r"dgram\.createSocket|dns\.(?:lookup|resolve\w*)|(?:axios|superagent|needle|undici|got|ky|request)(?:\.\w+)?)$")
SPAWN_CALL = re.compile(r"^(?:child_process\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)|execa(?:\.\w+)?|shelljs\.exec)$")
EVAL_CALL = re.compile(r"^(?:eval|Function|vm\.(?:runIn\w+|Script|compileFunction))$")
FS_READ = re.compile(r"^(?:fs|fs-extra)(?:\.promises)?\.(?:readFile|readFileSync|readdir|readdirSync|createReadStream|copyFile|copyFileSync|cp|cpSync)$")
FS_WRITE = re.compile(r"^(?:fs|fs-extra)(?:\.promises)?\.(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|copyFile|copyFileSync|rename|renameSync|symlink|symlinkSync)$")
HOST_CALL = re.compile(r"^os\.(?:hostname|userInfo|networkInterfaces)$")

SECRET_NAME = re.compile(r"TOKEN|SECRET|PASSW|PRIVATE|API_?KEY|ACCESS_?KEY|CREDENTIAL|MNEMONIC|^NPM_|^AWS_|^GITHUB_|^GH_|^CI_JOB", re.I)
SENSITIVE_PATH = re.compile(
    r"\.ssh\b|id_rsa|id_ed25519|id_ecdsa|\.npmrc|\.pypirc|\.netrc|\.aws\b|\.git-credentials|\.docker[/\\ ]|\.kube\b|"
    r"\.(?:bash|zsh)_history|/etc/(?:passwd|shadow)|Login Data|Local State|leveldb|keychain|keystore|wallet|\.gnupg|"
    r"\.config[/\\ ]gcloud|\.azure\b|\.vault-token|Cookies\b|\.electrum|\.ethereum|\.bittensor", re.I)
PERSIST_PATH = re.compile(
    r"\.bashrc|\.zshrc|\.bash_profile|\.profile\b|crontab|/etc/cron|/etc/rc\.local|LaunchAgents|LaunchDaemons|"
    r"systemd[/\\ ]|autostart|Start Menu.{0,40}Startup|CurrentVersion\\+Run", re.I)
PERSIST_CMD = re.compile(r"\bcrontab\b|\bschtasks\b|\blaunchctl\s+(?:load|bootstrap)|\bsystemctl\s+(?:--user\s+)?enable|\breg\s+add\b.{0,80}\\Run\b", re.I)
SHELL_DOWNLOAD = re.compile(
    r"(?:curl|wget)\b[^\n;&]{0,200}(?:\|\s*(?:ba|z|da)?sh\b|\s-[oO]\b|\s--output\b|>\s*\S)|"
    r"\|\s*(?:ba|z|da)?sh\b.{0,80}(?:curl|wget)|Invoke-WebRequest|\biwr\s|\birm\s.{0,100}\|\s*iex|"
    r"powershell(?:\.exe)?\s+(?:-\w+\s+)*-(?:e|enc|encodedcommand)\b|certutil\s.{0,60}-urlcache|\bbitsadmin\b|\bmshta\b", re.I)
URL = re.compile(r"(?:https?|wss?|ftp)://([^/'\"`\s|)<>\\?#]+)", re.I)
BENIGN_URL_HOST = re.compile(r"^(?:localhost|[\w.-]*\.local|www\.w3\.org)$", re.I)
COLLECTOR = re.compile(
    r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org|pastebin\.com|ngrok|oast\.(?:fun|me|pro|live|site|online)|"
    r"burpcollaborator|interact\.sh|pipedream\.net|webhook\.site|requestbin|canarytokens|dnslog|transfer\.sh|"
    r"bashupload|hookbin|api\.ipify|ifconfig\.me|ipinfo\.io", re.I)
WALLET_ADDRESS = re.compile(r"0x\[[^\]]*a-f[^\]]*\]\{40\}|\[13\]\[a-km-zA-HJ-NP-Z1-9\]|bc1\[|T\[[1-9A-Za-z-]+\]\{33\}")
CLIPBOARD = re.compile(r"clipboardy|copy-paste|pbcopy|pbpaste|xclip|Set-Clipboard|Get-Clipboard|navigator\.clipboard", re.I)

SENSITIVE_TAGS = {"env", "file", "host"}
FUNCTIONS = ("arrow_function", "function_expression", "function_declaration", "function", "generator_function")
Flags = dict


def walk(node, limit: int = MAX_NODES):
    """Pre-order, iterative, bounded."""
    stack, seen = [node], 0
    while stack and seen < limit:
        n = stack.pop()
        seen += 1
        yield n
        stack.extend(reversed(n.named_children))


def text(node) -> str:
    return node.text.decode("utf-8", errors="replace")


def literal(node) -> str:
    """The value of a string node (escapes resolved well enough to be matched)."""
    out = []
    for part in node.named_children:
        if part.type == "string_fragment":
            out.append(text(part))
        elif part.type == "escape_sequence":
            raw = text(part)
            try:
                if raw.startswith(("\\x", "\\u")):
                    out.append(chr(int(raw[2:].strip("{}"), 16)))
                else:
                    out.append({"\\n": "\n", "\\t": "\t", "\\r": "\r"}.get(raw, raw[1:]))
            except (ValueError, OverflowError):
                out.append(raw)
    return "".join(out)


def b64(value: str) -> Optional[str]:
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


def args_of(call) -> list:
    a = call.child_by_field_name("arguments")
    if a is None:
        return []
    return [c for c in a.named_children if c.type != "comment"] if a.type == "arguments" else [a]


class File:
    def __init__(self, path: str, source: str):
        self.path = path
        self.root = Parser(JS).parse(source.encode("utf-8", errors="replace")).root_node
        self.nodes = list(walk(self.root))
        self.alias: dict[str, str] = {}             # local name -> "module.member"
        self.values: dict[str, object] = {}         # local name -> the expression assigned to it
        self.tags: dict[str, set] = {}
        self.functions: dict[str, list] = {}        # local function name -> parameter names
        self.imports: list[str] = []
        self.flags: Flags = {}
        self.hits: list[tuple[str, str]] = []
        self.folding: set = set()

    def mark(self, flag: str, detail: str = "") -> None:
        if flag not in self.flags:
            self.flags[flag] = True
            self.hits.append((flag, f"{self.path}: {detail or DESCRIBE[flag]}"[:240]))

    # ---- names -----------------------------------------------------------
    def bind(self) -> None:
        for n in self.nodes:
            if n.type == "variable_declarator":
                self._declare(n.child_by_field_name("name"), n.child_by_field_name("value"))
            elif n.type in ("assignment_expression", "augmented_assignment_expression"):
                left = n.child_by_field_name("left")
                if left is not None and left.type in ("identifier", "object_pattern"):
                    self._declare(left, n.child_by_field_name("right"))
            elif n.type == "import_statement":
                self._import(n)
            elif n.type == "function_declaration":
                name = n.child_by_field_name("name")
                if name is not None:
                    self.functions[text(name)] = self.params(n)

    def _declare(self, name, value) -> None:
        if name is None or value is None:
            return
        source = self.path_of(value)
        if name.type == "identifier":
            key = text(name)
            self.values.setdefault(key, value)
            if value.type in FUNCTIONS:
                self.functions[key] = self.params(value)
            if source:
                self.alias[key] = source
        elif name.type == "object_pattern":
            for p in name.named_children:
                if p.type == "shorthand_property_identifier_pattern" and source:
                    self.alias[text(p)] = f"{source}.{text(p)}"
                elif p.type == "pair_pattern" and source:
                    key, val = p.child_by_field_name("key"), p.child_by_field_name("value")
                    if key is not None and val is not None and val.type == "identifier":
                        self.alias[text(val)] = f"{source}.{text(key)}"

    def _import(self, node) -> None:
        source = node.child_by_field_name("source")
        if source is None:
            return
        module = self.module(literal(source))
        self.imports.append(literal(source))
        for n in walk(node, 200):
            if n.type == "import_specifier":
                name, alias = n.child_by_field_name("name"), n.child_by_field_name("alias")
                if name is not None:
                    self.alias[text(alias or name)] = f"{module}.{text(name)}"
            elif n.type in ("namespace_import", "import_clause"):
                for c in n.named_children:
                    if c.type == "identifier":
                        self.alias[text(c)] = module

    @staticmethod
    def module(name: str) -> str:
        name = name.removeprefix("node:")
        return {"dns/promises": "dns", "fs/promises": "fs.promises"}.get(name, name)

    @staticmethod
    def params(fn) -> list:
        p = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
        if p is None:
            return []
        if p.type == "identifier":
            return [text(p)]
        return [text(n) for n in walk(p, 60) if n.type in ("identifier", "shorthand_property_identifier_pattern")]

    def path_of(self, node, depth: int = 0) -> Optional[str]:
        """``cp.execSync``, ``require('https').request`` or ``x['exe' + 'c']`` as ``module.member``."""
        if node is None or depth > 8:
            return None
        t = node.type
        if t == "identifier":
            return self.alias.get(text(node), text(node))
        if t in ("await_expression", "parenthesized_expression"):
            return self.path_of(node.named_children[0], depth + 1) if node.named_children else None
        if t == "call_expression":
            fn, args = node.child_by_field_name("function"), args_of(node)
            if fn is not None and args and (text(fn) in ("require", "import") or fn.type == "import"):
                name = self.fold(args[0])
                return self.module(name) if name else None
            return None
        if t == "new_expression":
            return self.path_of(node.child_by_field_name("constructor"), depth + 1)
        if t in ("member_expression", "subscript_expression"):
            base = self.path_of(node.child_by_field_name("object"), depth + 1)
            if t == "member_expression":
                prop = node.child_by_field_name("property")
                member = text(prop) if prop is not None else None
            else:
                member = self.fold(node.child_by_field_name("index"))
            if not base or not member:
                return None
            base = base.removeprefix("globalThis.").removeprefix("global.").removeprefix("window.")
            return member if base in ("globalThis", "global", "window") else f"{base}.{member}"
        return None

    # ---- constant folding --------------------------------------------------
    def fold(self, node, depth: int = 0) -> Optional[str]:
        """The string this expression always is, or None."""
        if node is None or depth > 8:
            return None
        t = node.type
        if t == "string":
            return literal(node)
        if t == "template_string":
            out = []
            for part in node.named_children:
                if part.type == "template_substitution":
                    inner = self.fold(part.named_children[0], depth + 1) if part.named_children else None
                    if inner is None:
                        return None
                    out.append(inner)
                else:
                    out.append(text(part))
            return "".join(out)
        if t == "parenthesized_expression" and node.named_children:
            return self.fold(node.named_children[0], depth + 1)
        if t == "identifier":
            key = text(node)
            if key in self.folding or key not in self.values:
                return None
            self.folding.add(key)
            try:
                return self.fold(self.values[key], depth + 1)
            finally:
                self.folding.discard(key)
        if t == "binary_expression":
            op = node.child_by_field_name("operator")
            if op is None or text(op) != "+":
                return None
            left = self.fold(node.child_by_field_name("left"), depth + 1)
            right = self.fold(node.child_by_field_name("right"), depth + 1) if left is not None else None
            return None if right is None else (left + right)[:8192]
        if t == "call_expression":
            return self.decoded(node, depth)
        return None

    def decoded(self, node, depth: int = 0) -> Optional[str]:
        """``atob(lit)``, ``Buffer.from(lit, 'base64').toString()``, ``String.fromCharCode(..)``, ``[..].join('')``."""
        fn, args = node.child_by_field_name("function"), args_of(node)
        if fn is None:
            return None
        name = text(fn)
        if name == "atob" and args:
            inner = self.fold(args[0], depth + 1)
            return b64(inner) if inner else None
        if name == "String.fromCharCode":
            try:
                codes = [int(text(a), 0) for a in args[:4096]]
                return "".join(map(chr, codes))
            except (ValueError, OverflowError):
                return None
        if fn.type != "member_expression":
            return None
        obj, prop = fn.child_by_field_name("object"), fn.child_by_field_name("property")
        if obj is None or prop is None:
            return None
        method = text(prop)
        if method == "toString" and obj.type == "call_expression":
            inner_fn, inner_args = obj.child_by_field_name("function"), args_of(obj)
            if inner_fn is not None and text(inner_fn) == "Buffer.from" and len(inner_args) == 2:
                value, encoding = self.fold(inner_args[0], depth + 1), self.fold(inner_args[1], depth + 1)
                if value and encoding == "base64":
                    return b64(value)
                if value and encoding == "hex":
                    try:
                        return bytes.fromhex(value).decode("utf-8")
                    except ValueError:
                        return None
        if method == "join" and obj.type == "array":
            parts = [self.fold(c, depth + 1) for c in obj.named_children[:512]]
            sep = self.fold(args[0], depth + 1) if args else ","
            if sep is not None and all(p is not None for p in parts):
                return sep.join(parts)[:8192]
        return None

    def is_encoded(self, node) -> bool:
        """Built from encoded or scattered pieces, not written out."""
        pieces = 0
        for n in walk(node, 200):
            if n.type == "call_expression" and self.decoded(n) is not None:
                return True
            if n.type == "string":
                pieces += 1
            elif n.type == "identifier" and text(n) in self.values:
                value = self.values[text(n)]
                if value is not None and value.type == "call_expression" and self.decoded(value) is not None:
                    return True
        return pieces >= 3 and self.fold(node) is not None

    def strings(self, node) -> str:
        """Everything textual inside an expression, with names followed one step."""
        out: list[str] = []
        for n in walk(node, MAX_SUBTREE):
            if n.type == "string":
                out.append(literal(n))
            elif n.type == "string_fragment" and n.parent is not None and n.parent.type == "template_string":
                out.append(text(n))
            elif n.type == "identifier":
                folded = self.fold(n)
                if folded:
                    out.append(folded)
                else:
                    value = self.values.get(text(n))
                    if value is not None:
                        out.extend(literal(s) for s in walk(value, 120) if s.type == "string")
            elif n.type == "call_expression":
                folded = self.decoded(n)
                if folded:
                    out.append(folded)
        return " ".join(out)[:4096]

    # ---- what a value carries ---------------------------------------------
    def env_tag(self, node) -> Optional[str]:
        """For a ``process.env`` node: what reading it here yields."""
        parent = node.parent
        if parent is None:
            return "env"
        if parent.type == "member_expression" and parent.child_by_field_name("object") == node:
            prop = parent.child_by_field_name("property")
            return "secret" if prop is not None and SECRET_NAME.search(text(prop)) else None
        if parent.type == "subscript_expression" and parent.child_by_field_name("object") == node:
            key = self.fold(parent.child_by_field_name("index"))
            return "secret" if key is None or SECRET_NAME.search(key) else None
        # handing the environment to a child process is ordinary
        p = parent
        for _ in range(3):
            if p is None:
                break
            if p.type == "pair":
                key = p.child_by_field_name("key")
                if key is not None and text(key).strip("'\"") == "env":
                    return None
            p = p.parent
        if parent.type == "binary_expression":
            return None
        return "env"

    def carried(self, node) -> set:
        tags: set = set()
        for n in walk(node, MAX_SUBTREE):
            if n.type == "identifier":
                tags |= self.tags.get(text(n), set())
            elif n.type == "shorthand_property_identifier":
                tags |= self.tags.get(text(n), set())
            elif n.type == "member_expression" and text(n) == "process.env":
                tag = self.env_tag(n)
                if tag:
                    tags.add(tag)
            elif n.type in ("call_expression", "new_expression"):
                fn = n.child_by_field_name("function") or n.child_by_field_name("constructor")
                path, args = self.path_of(fn) or "", args_of(n)
                if HOST_CALL.match(path):
                    tags.add("host")
                elif FS_READ.match(path) and args and SENSITIVE_PATH.search(self.strings(args[0])):
                    tags.add("file")
                elif SPAWN_CALL.match(path) and args and re.search(r"\b(?:whoami|hostname|ifconfig|ipconfig|uname -a)\b", self.strings(args[0])):
                    tags.add("host")
                elif NET_CALL.match(path):
                    tags.add("remote")
                elif (fn is not None and text(fn) == "atob") or self.decoded(n) is not None:
                    tags.add("decoded")
                elif fn is not None and text(fn) == "Buffer.from" and len(args) == 2 and self.fold(args[1]) in ("base64", "hex"):
                    tags.add("decoded")
        return tags

    def propagate(self) -> None:
        for _ in range(3):
            changed = False

            def add(name: str, tags: set) -> None:
                nonlocal changed
                have = self.tags.setdefault(name, set())
                if not tags <= have:
                    have |= tags
                    changed = True

            for n in self.nodes:
                if n.type in ("variable_declarator", "assignment_expression", "augmented_assignment_expression"):
                    left = n.child_by_field_name("name") or n.child_by_field_name("left")
                    value = n.child_by_field_name("value") or n.child_by_field_name("right")
                    if left is None or value is None or value.type in FUNCTIONS:
                        continue
                    carried = self.carried(value)
                    if carried:
                        for part in walk(left, 40):
                            if part.type in ("identifier", "shorthand_property_identifier_pattern"):
                                add(text(part), carried)
                elif n.type == "call_expression":
                    fn, args = n.child_by_field_name("function"), args_of(n)
                    if fn is None:
                        continue
                    # a local function called with sensitive data hands it to its parameters
                    if fn.type == "identifier" and text(fn) in self.functions:
                        for name, arg in zip(self.functions[text(fn)], args):
                            carried = self.carried(arg)
                            if carried:
                                add(name, carried)
                    # callbacks of a network call receive remote data
                    path = self.path_of(fn) or ""
                    remote = bool(NET_CALL.match(path))
                    if not remote and fn.type == "member_expression":
                        prop, obj = fn.child_by_field_name("property"), fn.child_by_field_name("object")
                        remote = (prop is not None and text(prop) in ("on", "then", "pipe") and obj is not None
                                  and "remote" in self.carried(obj))
                    if remote:
                        for a in args:
                            if a.type in FUNCTIONS:
                                for name in self.params(a):
                                    add(name, {"remote"})
            if not changed:
                return

    # ---- capabilities ------------------------------------------------------
    def check(self) -> None:
        net_handles: set = set()
        for n in self.nodes:
            if n.type == "variable_declarator":
                name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
                if name is not None and value is not None and value.type in ("call_expression", "new_expression"):
                    fn = value.child_by_field_name("function") or value.child_by_field_name("constructor")
                    if NET_CALL.match(self.path_of(fn) or ""):
                        net_handles.add(text(name))
        for n in self.nodes:
            if n.type == "member_expression" and text(n) == "process.env":
                tag = self.env_tag(n)
                if tag == "env":
                    self.mark("k_env_bulk")
                elif tag == "secret":
                    self.mark("k_env_secret")
            elif n.type in ("string", "template_string"):
                self.check_text(literal(n) if n.type == "string" else text(n))
            elif n.type == "regex":
                if WALLET_ADDRESS.search(text(n)):
                    self.flags["_wallet_re"] = True
            elif n.type in ("call_expression", "new_expression"):
                self.check_call(n, net_handles)

    def check_text(self, s: str) -> None:
        s = s[:8192]
        for host in URL.findall(s):
            host = host.split("@")[-1].split(":")[0]
            if BENIGN_URL_HOST.match(host):
                continue
            self.mark("k_url_endpoint", f"endpoint {host[:80]}")
            self.check_address(host)
        if COLLECTOR.search(s):
            self.mark("k_collector", f"address {COLLECTOR.search(s).group(0)[:80]}")
        if CLIPBOARD.search(s):
            self.flags["_clipboard"] = True

    def check_address(self, host: str) -> None:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return
        if not (ip.is_loopback or ip.is_link_local or ip.is_unspecified or
                ip in ipaddress.ip_network("10.0.0.0/8") or ip in ipaddress.ip_network("172.16.0.0/12")
                or ip in ipaddress.ip_network("192.168.0.0/16")):
            self.mark("k_ip_endpoint", f"address {host}")

    def check_call(self, n, net_handles: set) -> None:
        fn = n.child_by_field_name("function") or n.child_by_field_name("constructor")
        if fn is None:
            return
        args = args_of(n)
        path = self.path_of(fn) or ""
        folded = self.decoded(n) if n.type == "call_expression" else None
        if folded is not None or text(fn) == "atob" or (
                text(fn) == "Buffer.from" and len(args) == 2 and self.fold(args[1]) in ("base64", "hex")):
            self.mark("k_decode")
            if folded:
                self.check_text(folded)
        if text(fn) == "require" or fn.type == "import":
            if args:
                name = self.fold(args[0])
                if name is None:
                    self.mark("k_dyn_require")
                else:
                    self.imports.append(name)
                    if self.is_encoded(args[0]):
                        self.mark("k_obfuscated", f"module name built from pieces: {name[:60]}")
            return
        if fn.type == "subscript_expression" and self.is_encoded(fn.child_by_field_name("index")):
            self.mark("k_obfuscated", f"method name built from pieces: {path[:60]}")

        net = bool(NET_CALL.match(path))
        if net:
            self.mark("k_net", f"calls {path[:60]}")
            for a in args:
                if a.type == "object":
                    for pair in a.named_children:
                        if pair.type == "pair":
                            key, value = pair.child_by_field_name("key"), pair.child_by_field_name("value")
                            if key is not None and text(key).strip("'\"") in ("host", "hostname"):
                                host = self.fold(value)
                                if host and not BENIGN_URL_HOST.match(host):
                                    self.mark("k_url_endpoint", f"endpoint {host[:80]}")
                                    self.check_address(host)
                                    self.check_text("https://" + host)
                elif args and a == args[0]:
                    target = self.fold(a)
                    if target and self.is_encoded(a):
                        self.mark("k_obfuscated", "address built from encoded pieces")
                        self.check_text(target)
        sends = net
        if not sends and fn.type == "member_expression":
            obj, prop = fn.child_by_field_name("object"), fn.child_by_field_name("property")
            sends = (obj is not None and prop is not None and text(prop) in ("write", "end", "send", "post", "emit")
                     and text(obj) in net_handles)
        if sends:
            carried: set = set()
            for a in args:
                if a.type not in FUNCTIONS:
                    carried |= self.carried(a)
            if carried & SENSITIVE_TAGS:
                self.mark("x_flow_data", f"{'/'.join(sorted(carried & SENSITIVE_TAGS))} data passed to {path[:60] or text(fn)[:60]}")
            if "secret" in carried:
                self.mark("x_flow_secret", f"secret variable passed to {path[:60] or text(fn)[:60]}")

        if HOST_CALL.match(path):
            self.mark("k_host_info", f"calls {path}")
        if FS_READ.match(path) and args:
            where = self.strings(args[0])
            if SENSITIVE_PATH.search(where):
                self.mark("k_sensitive_read", f"reads {SENSITIVE_PATH.search(where).group(0)[:40]}")
        if FS_WRITE.match(path) and args:
            where = self.strings(args[-1] if path.endswith(("copyFile", "copyFileSync", "rename", "renameSync", "symlink", "symlinkSync")) else args[0])
            if PERSIST_PATH.search(where):
                self.mark("k_persist", f"writes {PERSIST_PATH.search(where).group(0)[:40]}")
        if SPAWN_CALL.match(path) and args:
            self.mark("k_spawn", f"calls {path}")
            command = " ".join(self.strings(a) for a in args[:2])
            if SHELL_DOWNLOAD.search(command):
                self.mark("k_shell_download", f"command {command[:80]}")
            if PERSIST_CMD.search(command):
                self.mark("k_persist", f"command {command[:80]}")
            if CLIPBOARD.search(command):
                self.flags["_clipboard"] = True
            self.check_text(command)
            if self.is_encoded(args[0]):
                self.mark("k_obfuscated", "command built from encoded pieces")
            carried = self.carried(args[0])
            if "decoded" in carried:
                self.mark("x_decoded_exec", "decoded text passed to a shell")
            if "remote" in carried:
                self.mark("x_remote_exec", "downloaded text passed to a shell")
        if EVAL_CALL.match(path) and args:
            code = args[-1] if path == "Function" else args[0]
            if self.fold(code) is None or self.is_encoded(code):
                self.mark("k_dyn_eval", f"calls {path}")
            carried = self.carried(code)
            if "decoded" in carried or self.is_encoded(code):
                self.mark("x_decoded_exec", f"decoded text passed to {path}")
            if "remote" in carried:
                self.mark("x_remote_exec", f"downloaded text passed to {path}")

    def analyse(self) -> None:
        self.bind()
        self.propagate()
        self.check()
        if self.flags.get("_clipboard") or any(m.startswith(("clipboardy", "copy-paste")) for m in self.imports):
            if self.flags.get("_wallet_re"):
                self.mark("k_clipboard_wallet")
        sensitive = any(self.flags.get(k) for k in ("k_env_bulk", "k_sensitive_read", "k_host_info", "x_flow_data"))
        if sensitive and self.flags.get("k_net"):
            self.mark("x_source_and_net")


def resolve(base: str, target: str, known: dict) -> Optional[str]:
    if not target.startswith("."):
        return None
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(base), target))
    for candidate in (joined, joined + ".js", joined + ".cjs", joined + ".mjs", joined + "/index.js"):
        if candidate in known:
            return candidate
    return None


HOOKS = ("preinstall", "install", "postinstall")
NODE_FILE = re.compile(r"\bnode\s+(?:-[-\w]+\s+)*[\"']?([\w./-]+?(?:\.(?:c|m)?js)?)[\"']?(?=\s|$|;|&|\|)")
NODE_EVAL = re.compile(r"\bnode\s+(?:-e|--eval|-p)\s+([\"'])(.{1,4000})\1", re.S)


def analyse(files: Iterable[tuple[str, str]], install_scripts: dict) -> tuple[dict, list[tuple[str, str]]]:
    """``files``: (path inside the package, text). Returns capability features (0/1) and evidence."""
    features = {k: 0.0 for k in CAPABILITIES}
    hits: list[tuple[str, str]] = []
    parsed: dict[str, File] = {}
    total = 0
    for path, source in files:
        path = path.split("/", 1)[1] if path.startswith("package/") else path
        if not path.lower().endswith(SCRIPT_EXTS) or path.lower().endswith(".d.ts"):
            continue
        if len(parsed) >= MAX_FILES or total >= MAX_TOTAL:
            break
        source = source[:MAX_FILE]
        total += len(source)
        parsed[path] = File(path, source)

    commands = [str(install_scripts.get(k) or "") for k in HOOKS]
    for i, command in enumerate(c for c in commands if c):
        for j, m in enumerate(NODE_EVAL.finditer(command)):
            parsed[f"<hook {i}.{j}>"] = File(f"<hook {i}.{j}>", m.group(2))

    for f in parsed.values():
        try:
            f.analyse()
        except (RecursionError, ValueError, OverflowError):
            continue
        for flag in f.flags:
            if flag in features:
                features[flag] = 1.0
        hits.extend(f.hits)

    # what runs at install time
    queue = [p for p in parsed if p.startswith("<hook ")]
    for command in commands:
        if not command:
            continue
        if SHELL_DOWNLOAD.search(command):
            features["k_shell_download"] = features["x_hook_shell_download"] = 1.0
            hits.append(("x_hook_shell_download", f"install hook: {command[:120]}"))
        if PERSIST_CMD.search(command) or PERSIST_PATH.search(command):
            features["k_persist"] = 1.0
        for host in URL.findall(command):
            features["x_hook_net"] = features["k_url_endpoint"] = 1.0
            try:
                if not ipaddress.ip_address(host.split(":")[0]).is_loopback:
                    features["k_ip_endpoint"] = 1.0
            except ValueError:
                pass
        for target in NODE_FILE.findall(command):
            found = resolve("package.json", "./" + target.removeprefix("./"), parsed)
            if found:
                queue.append(found)
    seen: set = set()
    while queue and len(seen) < 60:
        path = queue.pop()
        if path in seen:
            continue
        seen.add(path)
        f = parsed[path]
        for target in f.imports:
            found = resolve(path, target, parsed)
            if found:
                queue.append(found)
        for hook_flag, sources in (("x_hook_net", ("k_net",)), ("x_hook_spawn", ("k_spawn",)),
                                   ("x_hook_source", ("k_env_bulk", "k_sensitive_read", "k_host_info", "k_env_secret")),
                                   ("x_hook_eval", ("k_dyn_eval", "x_decoded_exec", "x_remote_exec")),
                                   ("x_hook_flow", ("x_flow_data",)), ("x_hook_shell_download", ("k_shell_download",))):
            if any(f.flags.get(s) for s in sources) and not features[hook_flag]:
                features[hook_flag] = 1.0
                hits.append((hook_flag, f"{path} (run at install): {DESCRIBE[hook_flag]}"[:240]))
    # combinations first: they are what an answer's evidence should lead with
    hits.sort(key=lambda h: (not h[0].startswith("x_"), h[0]))
    return features, hits[:40]
