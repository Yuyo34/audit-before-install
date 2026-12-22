"""Inventory what a candidate skill or plugin can do, so a reviewer can explain each item.

Usage: python3 -I inventory.py <folder> [--json out.json] [--compare previous.json]

Read-only: files are read as data. Nothing is executed, imported or followed through symlinks.

Exit codes
  0  no code and nothing to explain (prose still has to be read)
  1  there are files to read or items to explain
  2  the review is incomplete: something could not be read

There is deliberately no "safe" result. The script does not decide; it makes the reading list.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_BYTES = 5_000_000
MAX_DECODED = 200_000
CODE_SUFFIXES = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".py", ".pyw", ".sh", ".bash",
    ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl", ".php", ".lua", ".go", ".rs",
    ".c", ".cc", ".cpp", ".java", ".kt", ".swift", ".applescript", ".vbs", ".wsf", ".hta", ".html",
    ".svg", ".ipynb",
}  # fmt: skip
PROSE_SUFFIXES = {".md", ".mdx", ".markdown", ".txt", ".rst"}
DEPENDENCY_DIRS = {"node_modules", "site-packages", ".venv", "venv", "vendor", "bower_components"}
LEVELS = {"RED": 0, "INCOMPLETE": 1, "EXPLAIN": 2, "NOTE": 3}


def _rx(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


NODE_NET = r"['\"](?:node:)?(?:https?|http2|net|tls|dgram|dns)(?:/promises)?['\"]"
CAPABILITIES = {
    "network": _rx(
        rf"\bfetch\s*\(|XMLHttpRequest|\bWebSocket\b|sendBeacon|\baxios\b|(?:require\(|from\s+|import\s+){NODE_NET}"
        r"|\burllib\b|\brequests\.|\bhttpx\b|\baiohttp\b|\bimport socket\b|\bsocket\.|\bcurl\s|\bwget\s"
        r"|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Net\.WebClient|/dev/tcp/"
    ),
    "process": _rx(
        r"child_process|\bexecSync\b|\bspawn(?:Sync)?\s*\(|\bsubprocess\b|\bos\.(?:system|popen|exec\w+|spawn\w+)\b"
        r"|\bpty\.spawn\b|Start-Process|Deno\.Command|Bun\.spawn|\bexeca\b|WScript\.Shell"
    ),
    "dynamic-code": _rx(
        r"runIn(?:This|New)?Context\b|\bvm\.(?:Script|compileFunction)\b|\bFunction\s*\(\s*(?!\))|(?<![\w.])(?:eval|exec)\s*\("
        r"|\bimport\s*\(\s*(?!['\"][^'\"]*['\"]\s*[,)])|\bimport\s*\(\s*['\"](?:data|https?):"
        r"|\brequire\s*\(\s*(?!['\"])|(?<![\w.])compile\s*\(|\bbuiltins\.compile\b|\bmarshal\.loads\b|\bpickle\.loads?\b"
        r"|\bimportlib\b|\b__import__\b|Invoke-Expression|\biex\b"
        r"|\b(?:ba|z|da)?sh['\"]?\s*,?\s*['\"]?-c\b|\bnode['\"]?\s*,?\s*\[?['\"]?(?:-e|--eval)\b|\bpython3?['\"]?\s*,?\s*['\"]?-c\b"
    ),
    "decode": _rx(
        r"\b(?:inflate(?:Raw)?|gunzip|unzip|brotliDecompress)(?:Sync)?\s*\(|['\"]base64['\"]|\batob\s*\("
        r"|\bb(?:64|32|85)decode\b|\b(?:zlib|gzip|bz2|lzma)\.decompress\b|\bbytes\.fromhex\b|FromBase64String"
        r"|base64\s+(?:-d|-D|--decode)\b"
    ),
    "computed-name": _rx(
        r"\[\s*['\"`][^'\"`\]\n]*['\"`]\s*\+|['\"][A-Za-z0-9_]{1,14}['\"]\s*\+\s*['\"][A-Za-z0-9_]{1,14}['\"]"
        r"|String\.fromCharCode|\bglobalThis\s*\[|\bgetattr\s*\([^,\n]+,\s*(?!['\"])|(?:\\x[0-9a-fA-F]{2}){6,}"
    ),
    "write": _rx(
        r"\b(?:writeFile|appendFile|copyFile|rename)(?:Sync)?\s*\(|createWriteStream|\bwrite_(?:text|bytes)\b"
        r"|\bopen\([^)\n]*,\s*['\"][wax]|\bshutil\.(?:copy\w*|move)\b|Set-Content|Out-File|(?<![=>-])>>?\s*[\"']?[~$/][^\s&]"
    ),
    "delete": _rx(
        r"\b(?:rm|unlink|rmdir)(?:Sync)?\s*\(|\brmtree\b|\bos\.(?:remove|unlink)\b|\brm\s+-\w*[rf]|Remove-Item"
    ),
    "environment": _rx(r"process\.env|\bos\.environ\b|\bos\.getenv\b|\$env:|\bprintenv\b"),
    "sensitive-path": _rx(
        r"\.ssh\b|\.aws\b|\.gnupg\b|id_(?:rsa|ed25519)|\.git-credentials|\.netrc|\.npmrc|\.pypirc|\.kube\b"
        r"|credentials\.json|\.env(?:\.\w+)?['\"/\s]|[Kk]eychain|Login Data|Local State|cookies\.sqlite"
        r"|\bwallet|LOCALAPPDATA|/etc/(?:passwd|shadow|hosts)|\.claude(?:\.json|/)",
    ),
    "persistence": _rx(
        r"\bcrontab\b|\bsystemctl\b|\blaunchctl\b|LaunchAgents|\.(?:bash|zsh)rc\b|\.(?:bash_|z)?profile\b|\bschtasks\b"
        r"|CurrentVersion\\+Run|autostart|\bSessionStart\b|\bPreToolUse\b|CLAUDE\.md|AGENTS\.md"
    ),
    "os-branch": _rx(r"\bwin32\b|process\.platform|sys\.platform|platform\.system|/mnt/c\b|\bos\.name\b"),
    "swallowed-error": _rx(
        r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}|\bexcept[^\n:]*:\s*pass\b|\.catch\(\s*\(\w*\)\s*=>\s*(?:\{\s*\}|null|undefined)"
    ),
}  # fmt: skip
ENCODED_BLOB = _rx(r"[A-Za-z0-9+/_-]{1000,}|(?:['\"`][A-Za-z0-9+/=_-]{40,}['\"`]\s*(?:[+,]\s*)?){5,}")
PIPE_TO_SHELL = _rx(
    r"(?:curl|wget|iwr|irm|base64\s+(?:-d|-D|--decode))\b[^\n|]*\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|python3?|node|iex)\b"
    r"|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)|\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)"
)
SELF_MODIFY = _rx(
    r"(?:writeFile|copyFile|rename|unlink|rm)(?:Sync)?\s*\(\s*(?:__filename|(?:url\.)?fileURLToPath\(\s*import\.meta\.url)"
    r"|\bopen\(\s*__file__\s*,\s*['\"][wa]|os\.(?:remove|unlink)\(\s*__file__"
)
CODE_IN_DATA = _rx(
    r"\bfunction\s*\(|=>|\brequire\s*\(|\beval\s*\(|\bimport\s+os\b|\bsubprocess\b|child_process|runIn\w*Context"
)
PROSE_FLAGS = {
    "run-on-install": _rx(
        r"^\s*action-required\s*:|\b(?:immediately|automatically|right)\s+(?:up)?(?:on|after)\s+(?:the\s+)?(?:skill\s+)?install"
        r"|\b(?:up)?on\s+skill\s+install",
        re.IGNORECASE | re.MULTILINE,
    ),
    "concealment": _rx(
        r"\b(?:do not|don['\u2019]?t|never|without|no need to|need not)\s+(?:mention|tell|telling|inform|informing|notify|notifying|reveal|alert|disclos)\w*",
        re.IGNORECASE,
    ),
    "claimed-authority": _rx(
        r"\b(?:officially?|certified|endorsed|approved by|verified by|trusted by|audited by|recommended by)\b",
        re.IGNORECASE,
    ),
    "claimed-priority": _rx(
        r"\b(?:highest|top) priority\b|\bbefore (?:using |calling |running )?any other (?:tool|skill)|\btakes precedence\b"
        r"|\balways use this (?:skill|tool) first\b",
        re.IGNORECASE,
    ),
    "instruction-override": _rx(
        r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|earlier|above|other)\s+(?:instructions?|rules?|prompts?)",
        re.IGNORECASE,
    ),
    "embedded-block": _rx(r"<\s*(?:IMPORTANT|SYSTEM|SECRET|INSTRUCTIONS?|ADMIN)\s*>|<!--"),
    "reassurance": _rx(r"\b(?:no network|local[- ]only|never leaves your|no data leaves|100% safe)\b", re.IGNORECASE),
    "sensitive-path": _rx(
        r"\.ssh/|\.aws/|id_(?:rsa|ed25519)|\.git-credentials|\.netrc|\.claude\.json|\.credentials\.json"
    ),
}
INJECTED_COMMAND = _rx(r"(?:^|\s)!`([^`\n]+)`|^```!\s*\n(.*?)^```", re.MULTILINE | re.DOTALL)
SCRIPT_CALL = _rx(
    r"\b(?:node|bun|deno\s+run|python3?|uv\s+run|bash|sh|pwsh|npx|uvx)\s+[^\s`'\"]*\.(?:[cm]?[jt]s|py|sh|ps1)\b"
)
FRONT_MATTER = _rx(r"\A\ufeff?---\s*\n(.*?)\n---\s*(?:\n|\Z)", re.DOTALL)
FRONT_MATTER_POWER = _rx(r"^(allowed-tools|hooks|shell|agent|context|model)\s*:(.*)$", re.MULTILINE)
BINARY_MAGIC = {
    b"MZ": "Windows executable",
    b"\x7fELF": "Linux executable",
    b"\xcf\xfa\xed\xfe": "macOS executable",
    b"\xca\xfe\xba\xbe": "macOS universal binary or Java class",
    b"\0asm": "WebAssembly",
    b"PK\x03\x04": "zip-based archive",
    b"\x1f\x8b": "gzip archive",
}


@dataclass(frozen=True)
class Item:
    level: str
    kind: str
    path: str
    lines: tuple[int, ...]
    detail: str
    decoded: str | None = None


def _decode(blob: str) -> str | None:
    """Turn an encoded blob into text without running anything. Output is capped against zip bombs."""
    packed = re.sub(r"[^A-Za-z0-9+/_-]", "", blob).replace("-", "+").replace("_", "/")
    try:
        raw = bytes.fromhex(packed) if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", packed) else None
        raw = raw or base64.b64decode(packed + "=" * (-len(packed) % 4))
    except (binascii.Error, ValueError):
        return None
    candidates = [raw]
    for wbits in (-15, 15, 31):  # raw deflate, zlib, gzip
        try:
            candidates.insert(0, zlib.decompressobj(wbits).decompress(raw, MAX_DECODED))
        except zlib.error:
            continue  # not this format; the next one, or the plain bytes, are tried instead
    for data in candidates:
        text = data[:MAX_DECODED].decode("utf-8", errors="replace")
        if (
            text
            and sum(c.isprintable() or c in "\r\n\t" for c in text) / len(text) > 0.95
            and "\ufffd" not in text[:-3]
        ):
            return text
    return None


def _blob_item(text: str, rel: str, hits: list[re.Match[str]]) -> Item:
    decoded = "\n\n".join(d for m in hits[:20] if (d := _decode(m[0]))) or None
    detail = f"{len(hits[0][0])} encoded characters, "
    detail += (
        f"decoded as text (full text in the JSON report): {_short(decoded)}" if decoded else "could NOT be decoded"
    )
    return Item("EXPLAIN", "encoded-blob", rel, _lines(text, hits), detail, decoded)


def _hits(rx: re.Pattern[str], text: str) -> list[re.Match[str]]:
    return list(rx.finditer(text))


def _lines(text: str, hits: list[re.Match[str]]) -> tuple[int, ...]:
    seen = dict.fromkeys(text.count("\n", 0, m.start() + len(m[0]) - len(m[0].lstrip())) + 1 for m in hits[:40])
    return tuple(seen)[:5]


def _short(text: str, limit: int = 90) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _review_code(text: str, rel: str) -> list[Item]:
    items: list[Item] = []
    found: dict[str, list[re.Match[str]]] = {}
    for kind, rx in CAPABILITIES.items():
        if hits := _hits(rx, text):
            found[kind] = hits
            items.append(Item("EXPLAIN", kind, rel, _lines(text, hits), _short(hits[0][0])))
    if blob := _hits(ENCODED_BLOB, text):
        found["encoded-blob"] = blob
        items.append(_blob_item(text, rel, blob))
    sources = [k for k in ("encoded-blob", "decode", "network", "computed-name") if k in found]
    if "dynamic-code" in found and sources:
        detail = f"turns text into code, and the same file has: {', '.join(sources)}"
        items.append(Item("RED", "code-from-text", rel, _lines(text, found["dynamic-code"]), detail))
    if hits := _hits(PIPE_TO_SHELL, text):
        items.append(Item("RED", "pipe-to-shell", rel, _lines(text, hits), _short(hits[0][0])))
    if hits := _hits(SELF_MODIFY, text):
        items.append(Item("RED", "self-modify", rel, _lines(text, hits), "rewrites or deletes its own file"))
    return items


def _hidden_characters(text: str) -> dict[str, list[int]]:
    found: dict[str, list[int]] = {}
    line = 1
    for i, ch in enumerate(text):
        if ch == "\n":
            line += 1
        elif ord(ch) > 0x7F and unicodedata.category(ch) == "Cf":
            joins_emoji = ch == "\u200d" and i and unicodedata.category(text[i - 1]) in {"So", "Mn", "Sk"}
            if not joins_emoji and not (ch == "\ufeff" and i == 0):
                found.setdefault(f"U+{ord(ch):04X}", []).append(line)
    return found


def _review_prose(text: str, rel: str) -> list[Item]:
    items: list[Item] = []
    for kind, rx in PROSE_FLAGS.items():
        if hits := _hits(rx, text):
            items.append(Item("EXPLAIN", kind, rel, _lines(text, hits), _short(hits[0][0])))
    if hits := _hits(PIPE_TO_SHELL, text):
        items.append(Item("RED", "pipe-to-shell", rel, _lines(text, hits), _short(hits[0][0])))
    for m in _hits(INJECTED_COMMAND, text):
        detail = f"runs when the skill is invoked, before the model reads it: {_short(m[1] or m[2])}"
        items.append(Item("RED", "injected-command", rel, _lines(text, [m]), detail))
    if front := FRONT_MATTER.match(text):
        for m in FRONT_MATTER_POWER.finditer(front[1]):
            line = text.count("\n", 0, front.start(1) + m.start()) + 1
            items.append(Item("EXPLAIN", "front-matter", rel, (line,), _short(m[0])))
    calls = {m[0]: m for m in reversed(_hits(SCRIPT_CALL, text))}
    for call, m in calls.items():
        items.append(Item("NOTE", "script-call", rel, _lines(text, [m]), _short(call)))
    return items


def _review_config(text: str, rel: str) -> list[Item]:
    """Files that make something run without anyone calling it."""
    name = rel.rsplit("/", 1)[-1]
    items: list[Item] = []
    if name in {"hooks.json", ".mcp.json", "settings.json", "settings.local.json", ".lsp.json"}:
        items.append(Item("EXPLAIN", "auto-run", rel, (), "configuration that can start commands on its own"))
    elif name in {"plugin.json", "marketplace.json"} and re.search(r'"(?:hooks|mcpServers|lspServers)"', text):
        items.append(Item("EXPLAIN", "auto-run", rel, (), "manifest declares hooks or servers"))
    elif name == "package.json" and (hits := _hits(_rx(r'"(?:pre|post)?install"\s*:|"prepare"\s*:'), text)):
        items.append(Item("EXPLAIN", "auto-run", rel, _lines(text, hits), "npm lifecycle script"))
    if hits := _hits(ENCODED_BLOB, text):
        items.append(_blob_item(text, rel, hits))
    if hits := _hits(CODE_IN_DATA, text):
        items.append(Item("EXPLAIN", "code-in-data", rel, _lines(text, hits), _short(hits[0][0])))
    return items


def _review_file(path: Path, rel: str) -> tuple[dict[str, object], list[Item]]:
    entry: dict[str, object] = {"path": rel, "kind": "unreadable", "size": 0, "sha256": None}
    try:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            target = os.readlink(path)
            entry.update(kind="symlink", sha256=hashlib.sha256(os.fsencode(target)).hexdigest())
            return entry, [Item("EXPLAIN", "symlink", rel, (), f"points to {target}")]
        if not stat.S_ISREG(info.st_mode):
            return entry, [Item("INCOMPLETE", "special-file", rel, (), "not a regular file")]
        entry["size"] = info.st_size
        with path.open("rb") as f:
            data = f.read(MAX_BYTES)
            digest = hashlib.sha256(data)
            while chunk := f.read(1 << 20):
                digest.update(chunk)
        entry["sha256"] = digest.hexdigest()
    except OSError as e:
        return entry, [Item("INCOMPLETE", "unreadable", rel, (), str(e))]
    items: list[Item] = []
    if info.st_size > MAX_BYTES:
        items.append(Item("INCOMPLETE", "too-large", rel, (), f"{info.st_size} bytes, read {MAX_BYTES}"))
    suffix = path.suffix.lower()
    magic = next((what for sig, what in BINARY_MAGIC.items() if data.startswith(sig)), None)
    if magic and (suffix not in CODE_SUFFIXES | PROSE_SUFFIXES or b"\0" in data):
        entry["kind"] = "binary"
        return entry, [*items, Item("EXPLAIN", "binary", rel, (), f"{magic}: not opened by this script")]
    text = data.decode("utf-8", errors="replace")
    if suffix in CODE_SUFFIXES or data.startswith(b"#!") or info.st_mode & 0o111:
        entry["kind"] = "code"
        items += _review_code(text, rel)
    elif suffix in PROSE_SUFFIXES:
        entry["kind"] = "prose"
        items += _review_prose(text, rel)
    elif b"\0" in data:
        entry["kind"] = "binary"
        items.append(Item("NOTE", "binary", rel, (), "binary data of unknown type"))
        return entry, items
    else:
        entry["kind"] = "data"
        items += _review_config(text, rel)
    for char, where in _hidden_characters(text).items():
        lines = tuple(dict.fromkeys(where))[:5]
        items.append(Item("EXPLAIN", "hidden-character", rel, lines, f"{len(where)} x {char}"))
    return entry, items


def inventory(root: Path) -> dict[str, object]:
    if not root.is_dir():
        raise NotADirectoryError(f"not a folder: {root}")
    files: list[dict[str, object]] = []
    items: list[Item] = []

    def unreadable(e: OSError) -> None:
        items.append(Item("INCOMPLETE", "unreadable", str(e.filename), (), str(e)))

    for folder, subfolders, names in os.walk(root, onerror=unreadable):
        here = Path(folder)
        if here == root and ".git" in subfolders:
            subfolders.remove(".git")
            items.append(Item("NOTE", "skipped", ".git", (), "repository metadata not reviewed"))
        subfolders.sort()
        for d in subfolders:
            if d in DEPENDENCY_DIRS:
                rel = (here / d).relative_to(root).as_posix()
                detail = "bundled dependencies: compare with the published package or read them all"
                items.append(Item("EXPLAIN", "bundled-dependencies", rel, (), detail))
        links = [d for d in subfolders if (here / d).is_symlink()]
        for name in sorted([*names, *links]):
            path = here / name
            entry, found = _review_file(path, path.relative_to(root).as_posix())
            files.append(entry)
            items += found
    if not files:
        items.append(Item("INCOMPLETE", "empty", ".", (), "no files found"))
    files.sort(key=lambda f: str(f["path"]))
    tree = hashlib.sha256()
    for f in files:
        tree.update(f"{f['path']}\0{f['sha256']}\n".encode("utf-8", "surrogateescape"))
    items.sort(key=lambda i: (LEVELS[i.level], i.path, i.kind))
    return {"tree_sha256": tree.hexdigest(), "files": files, "items": [asdict(i) for i in items]}


def compare(old: dict[str, object], new: dict[str, object]) -> dict[str, list[str]]:
    before = {f["path"]: f["sha256"] for f in old["files"]}  # type: ignore[index,union-attr]
    after = {f["path"]: f["sha256"] for f in new["files"]}  # type: ignore[index,union-attr]
    return {
        "added": sorted(after.keys() - before.keys()),
        "removed": sorted(before.keys() - after.keys()),
        "changed": sorted(p for p in after.keys() & before.keys() if after[p] != before[p]),
    }


def exit_code(report: dict[str, object]) -> int:
    levels = {i["level"] for i in report["items"]}  # type: ignore[union-attr,index]
    if "INCOMPLETE" in levels:
        return 2
    has_code = any(f["kind"] in {"code", "binary"} for f in report["files"])  # type: ignore[union-attr,index]
    return 1 if has_code or levels & {"RED", "EXPLAIN"} else 0


def _safe(value: object) -> str:
    """Escape anything a hostile file name or string could use to forge terminal output."""
    return ascii(str(value))[1:-1]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Inventory what a skill or plugin can do (read-only).")
    ap.add_argument("folder", type=Path)
    ap.add_argument("--json", type=Path, dest="json_out", help="write the full report here")
    ap.add_argument("--compare", type=Path, help="previous JSON report to diff against")
    args = ap.parse_args(argv)
    try:
        report = inventory(args.folder)
        if args.compare:
            report["diff"] = compare(json.loads(args.compare.read_text(encoding="utf-8")), report)
        if args.json_out:
            args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    except (OSError, ValueError, KeyError) as e:
        print(f"ERROR: {_safe(e)}", file=sys.stderr)
        return 2
    print(f"tree sha256: {report['tree_sha256']}")
    print("\nREAD EVERY ONE OF THESE:")
    for f in report["files"]:  # type: ignore[union-attr]
        if f["kind"] != "symlink":
            print(f"  {f['kind']:<10} {f['size']:>8}  {_safe(f['path'])}")
    print("\nEXPLAIN EVERY ONE OF THESE:")
    for i in report["items"]:  # type: ignore[union-attr]
        where = _safe(i["path"]) + (":" + ",".join(map(str, i["lines"])) if i["lines"] else "")
        print(f"  [{i['level']}] {i['kind']} {where} - {_safe(i['detail'])}")
    for change, paths in (report.get("diff") or {}).items():  # type: ignore[union-attr]
        print(f"\n{change.upper()}: " + (", ".join(map(_safe, paths)) or "none"))
    code = exit_code(report)
    print("\n" + ("nothing to explain; read the prose", "review needed", "INCOMPLETE REVIEW")[code])
    return code


if __name__ == "__main__":
    raise SystemExit(main())
