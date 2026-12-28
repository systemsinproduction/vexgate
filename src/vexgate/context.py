"""Find the source code a reviewer had to read to approve a code finding.

A code finding has no global name the way a CVE does. Matching on the flagged line alone is unsafe:

    def list_tmp():                          def handler(request):
        cmd = "ls /tmp"                          cmd = request.args["cmd"]
        subprocess.run(cmd, shell=True)          subprocess.run(cmd, shell=True)

Both flagged lines are identical, but only the first is safe. So approvals are tied to the whole
enclosing function: Python via `ast`, brace languages via a small lexer. Whenever the structure is
not understood with confidence, the whole file is used. That asks for review more often than
needed, but never lets an approval cover code nobody looked at.
"""
from __future__ import annotations

import ast
from bisect import bisect_right
import hashlib
from pathlib import Path, PurePosixPath
import re
import warnings

MAX_SOURCE_BYTES = 5 * 1024 * 1024
MAX_HEADER_CHARS = 10_000

_JS_EXTS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
_BRACE_EXTS = _JS_EXTS | {
    ".java", ".kt", ".kts", ".scala", ".groovy", ".go", ".rs", ".swift", ".dart",
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".cs", ".php", ".m", ".mm",
}
_C_EXTS = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"}
# Newlines end a statement here. Elsewhere `;` does, and annotation lines must stay with their method.
_NEWLINE_EXTS = _JS_EXTS | {".go", ".kt", ".kts", ".swift", ".scala", ".groovy"}
# In these languages a function always announces itself, so `withDb(x) {` is recognised as a mere call.
_FUNCTION_WORD = {
    ".go": r"\bfunc\b", ".rs": r"\bfn\b", ".kt": r"\b(?:fun|constructor)\b", ".kts": r"\b(?:fun|constructor)\b",
    ".swift": r"\b(?:func|init|deinit|subscript)\b", ".scala": r"\bdef\b", ".php": r"\b(?:function|fn)\b",
    ".groovy": r"[\w>\]]\s+\w+\s*\(",
}
# `= {`, `({`, `: {` start a plain object, array or initializer list here. In Kotlin or Swift they start code.
_LITERAL_EXTS = _JS_EXTS | _C_EXTS | {".java", ".cs", ".dart", ".m", ".mm"}
_CONTROL_WORDS = {
    "if", "constexpr", "for", "while", "switch", "catch", "with", "using", "lock", "synchronized", "match", "when",
    "foreach", "elseif", "guard", "until", "fixed", "checked", "unchecked", "select", "return", "await", "try",
}
_CONTAINER_WORDS = (
    r"(?:class|interface|struct|enum|trait|impl|namespace|module|record|extension|protocol|union|actor|mod)"
)
_CONTAINER_RE = re.compile(
    rf"\b{_CONTAINER_WORDS}\s+[\w$]|\b(?:class|struct|enum|union|namespace|interface)\s*$|^\s*extern\b|\bimpl\s*<"
)
_OBJECT_RE = re.compile(r"\bobject\b(?!\s*\()")  # Kotlin and Scala only; elsewhere `object` is a type
# Blocks of code that no function keyword announces: accessors, computed properties, initializers.
_CODE_BLOCK_RE = {
    ".swift": re.compile(r"\bvar\s+\w+\s*:[^={]*$"),
    ".kt": re.compile(r"\b(?:get|set)\s*\([^()]*\)[^=]*$|^(?:\w+\s+)*init$"),
    ".java": re.compile(r"^static$"),
    ".cs": re.compile(r"[\w>\]?]\s+[\w.]+$"),
}
_CODE_BLOCK_RE[".kts"] = _CODE_BLOCK_RE[".kt"]
_CODE_BLOCK_RE.update({ext: _CODE_BLOCK_RE[".java"] for ext in _JS_EXTS})
_DIRECTIVE_RE = {
    ext: re.compile(r"#(?:\\\n|[^\n])*") for ext in _C_EXTS | {".cs", ".m", ".mm"}
} | {".swift": re.compile(r"#(?:if|elseif|else|endif|warning|error|sourceLocation)\b[^\n]*")}
# `record P(int x) {` and `class A(val x: Int) {`: the parentheses belong to the type, not to a function.
_CONTAINER_WITH_PARENS_RE = re.compile(
    r"\b(?:class|record|struct|interface|enum)\s+[\w$]+\s*(?:<[^(){}]*>)?\s*(?:@\w+\s*|\w+\s+|\bconstructor\s*)*\("
)
_PRIMARY_CONSTRUCTOR_EXTS = {".java", ".cs", ".groovy", ".dart"}
_REGEX_PRECEDERS = set("(,=:[!&|?{};+-*%~^<>")
_REGEX_KEYWORDS = {"return", "typeof", "case", "in", "of", "do", "else", "void", "delete", "throw", "new"}


def read_source(root: Path, rel_path: str) -> str | None:
    """Read a source file strictly inside `root` (no `..` or symlink escapes); None if unavailable."""
    try:
        base = root.resolve()
        path = (base / rel_path).resolve()
        if not path.is_relative_to(base) or not path.is_file() or path.stat().st_size > MAX_SOURCE_BYTES:
            return None
        return path.read_bytes().decode("utf-8", errors="surrogateescape").replace("\r\n", "\n").replace("\r", "\n")
    except (OSError, ValueError):
        return None


def normalize_block(text: str) -> str:
    """Ignore blank lines, trailing spaces and overall indentation, but keep relative indentation:
    in Python, moving a call out of an `if` changes nothing except its indent."""
    lines = [ln.rstrip().expandtabs(4) for ln in text.split("\n")]
    lines = [ln for ln in lines if ln]
    if not lines:
        return ""
    indent = min(len(ln) - len(ln.lstrip(" ")) for ln in lines)
    return "\n".join(ln[indent:] for ln in lines)


Span = tuple[int, int, int]  # first line, last line, last line of the signature; 1-based and inclusive


class SourceIndex:
    """Answers questions about files under one root, reading and analysing each file only once."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._rows: dict[str, list[str] | None] = {}
        self._spans: dict[str, list[Span]] = {}
        self._ids: dict[tuple[str, Span | None], tuple[str, str]] = {}

    def _load(self, rel_path: str) -> list[str] | None:
        if rel_path not in self._rows:
            src = read_source(self.root, rel_path)
            self._rows[rel_path] = None if src is None else src.split("\n")
            if src is not None:
                self._spans[rel_path] = function_spans(src, rel_path)
        return self._rows[rel_path]

    def lines(self, rel_path: str, start: int, end: int) -> str | None:
        rows = self._load(rel_path)
        return "\n".join(rows[start - 1:end]) if rows is not None and 1 <= start <= len(rows) else None

    def context_id(self, rel_path: str, line: int) -> tuple[str, str] | None:
        """Hashes of the code a reviewer has to read for this line, and of its function's signature.

        The signature is "" when the whole file is the context. None if the file is unavailable.
        """
        rows = self._load(rel_path)
        if rows is None:
            return None
        span = _span_at(self._spans[rel_path], line)
        if (rel_path, span) not in self._ids:
            signature = "" if span is None else _hash(normalize_block("\n".join(rows[span[0] - 1:span[2]])))
            self._ids[(rel_path, span)] = (_hash(_block(rows, span)), signature)
        return self._ids[(rel_path, span)]


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()[:24]


def enclosing_context(source: str, filename: str, line: int) -> str:
    """Return the normalized text of the outermost function around `line`, or of the whole file."""
    return _block(source.split("\n"), _span_at(function_spans(source, filename), line))


def _block(rows: list[str], span: Span | None) -> str:
    return normalize_block("\n".join(rows if span is None else rows[span[0] - 1:span[1]]))


def function_spans(source: str, filename: str) -> list[Span]:
    """Line spans of all outermost functions, in order. Empty if the structure is not understood."""
    ext = PurePosixPath(filename).suffix.lower()
    if ext in (".py", ".pyi"):
        spans = _python_function_lines(source)
    elif ext in _BRACE_EXTS:
        spans = _brace_function_lines(source, ext) or []
    else:
        return []
    outer: list[Span] = []
    for span in sorted(spans, key=lambda sp: (sp[0], -sp[1])):
        if not outer or span[1] > outer[-1][1]:
            outer.append(span)
    return outer


def _span_at(spans: list[Span], line: int) -> Span | None:
    """The function around `line`. If two share that line, both: the finding could be in either."""
    i = bisect_right(spans, (line, float("inf")))
    around = []
    while i and spans[i - 1][1] >= line:
        around.append(spans[i - 1])
        i -= 1
    return (around[-1][0], around[0][1], around[-1][2]) if around else None


def _python_function_lines(source: str) -> list[Span]:
    try:
        # Warnings about the scanned code are not ours to print, and `-W error` must not change the result.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    spans: list[Span] = []
    todo: list[ast.stmt] = list(tree.body)
    while todo:
        node = todo.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # Outermost function wins: a nested function can use variables set by the outer one.
            start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
            spans.append((start, node.end_lineno or node.lineno, max(node.lineno, node.body[0].lineno - 1)))
            continue
        for part in [node, *getattr(node, "handlers", []), *getattr(node, "cases", [])]:
            for name in ("body", "orelse", "finalbody"):
                todo.extend(getattr(part, name, None) or [])
    return spans


_FUNCTION, _CONTAINER, _UNKNOWN = "function", "container", "unknown"


class _Frame:
    __slots__ = ("char", "pos", "stmt_start", "kind", "trusted", "func_start", "before", "paren_word", "expression", "pending", "line_start")

    def __init__(self, char: str, pos: int, stmt_start: int) -> None:
        self.char = char
        self.pos = pos
        self.stmt_start = stmt_start      # where the current statement inside this frame began
        self.kind = _CONTAINER if char == "" else _UNKNOWN
        self.trusted = char == ""         # every enclosing block is a class, namespace or literal
        self.func_start = 0
        self.before = ""                  # for (...): the word in front of it
        self.paren_word: str | None = None  # word before the last (...) closed inside the current statement
        self.expression = False           # part of a longer expression, so `}` does not end the statement
        self.line_start = stmt_start      # start of the current line, not counting lines inside (...)
        self.pending: list[tuple[int, int]] = []  # functions in the current statement: (start, opening brace)


def _brace_function_lines(source: str, ext: str) -> list[Span] | None:
    """1-based line spans of function-like blocks. None if unsure (the caller then uses the whole file)."""
    spans = _function_spans(source, is_js=ext in _JS_EXTS, ext=ext)
    if spans is None:
        return None
    newlines = [m.start() for m in re.finditer("\n", source)]
    line_of = lambda pos: bisect_right(newlines, pos - 1) + 1  # noqa: E731
    lines = [(line_of(a), line_of(b), line_of(head)) for a, b, head in spans]
    if ext == ".scala":
        rows = source.split("\n")
        lines = [sp for sp in lines if not _nested_by_indentation(rows, sp[0])]
    return lines


def _nested_by_indentation(rows: list[str], line: int) -> bool:
    """Scala 3 nests functions by indentation alone, which the brace lexer cannot see."""
    indent = len(rows[line - 1]) - len(rows[line - 1].lstrip())
    for row in reversed(rows[:line - 1]):
        if row.strip() and len(row) - len(row.lstrip()) < indent:
            return not row.rstrip().endswith("{")
    return False


def _function_spans(src: str, *, is_js: bool, ext: str) -> list[tuple[int, int, int]] | None:
    """Return character spans `(start, end, opening brace)`, or None if the text cannot be lexed cleanly.

    Only functions whose enclosing blocks are all understood are returned. A callback inside a block of
    unknown nature may belong to a function that was not recognised, and would be too narrow a context.
    """
    n = len(src)
    code = list(src)  # `src` with comments and strings blanked, so their words cannot look like syntax
    root = _Frame("", -1, 0)
    stack = [root]
    spans: list[tuple[int, int, int]] = []
    template_depths: list[int] = []  # stack depth at each open `${` of a JS template literal
    i = 0
    prev = ""  # last significant character

    def skip_template(j: int) -> tuple[int, bool] | None:
        """Advance inside a template literal. Returns (next index, stopped at `${`)."""
        while j < n:
            if src[j] == "\\":
                j += 2
            elif src[j] == "`":
                return j + 1, False
            elif src.startswith("${", j):
                return j + 2, True
            else:
                j += 1
        return None

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if code[k] != "\n":
                code[k] = " "

    def end_statement(frame: _Frame, end: int, next_start: int) -> None:
        # A function lasts until its statement ends: `f = (q) => foo(() => {...}).bar(q)`.
        spans.extend((start, end, head) for start, head in frame.pending)
        frame.pending.clear()
        frame.stmt_start = next_start
        frame.paren_word = None

    skipped_from = -1  # start of the comment or string consumed by the previous step
    while i < n:
        if skipped_from >= 0:
            blank(skipped_from, i)
            skipped_from = -1
        c = src[i]
        if c.isspace():
            if c == "\n" and ext in _NEWLINE_EXTS and stack[-1].char in ("", "{", "${"):
                if _statement_ends_at_newline(src, code, i, prev, stack[-1]):
                    end_statement(stack[-1], i - 1, i + 1)
                stack[-1].line_start = i + 1
            i += 1
            continue
        if src.startswith("//", i) or (c == "#" and ext == ".php" and not src.startswith("#[", i)):
            end = src.find("\n", i)
            skipped_from, i = i, n if end < 0 else end
            continue
        if src.startswith("/*", i):
            end = src.find("*/", i + 2)
            if end < 0:
                return None
            skipped_from, i = i, end + 2
            continue
        if ext == ".php" and src.startswith("<<<", i):
            return None  # heredoc
        if c == "#" and ext in _DIRECTIVE_RE and not src[src.rfind("\n", 0, i) + 1:i].strip():
            directive = _DIRECTIVE_RE[ext].match(src, i)
            if directive:
                skipped_from, i = i, directive.end()
                continue
        if is_js and c == "'" and i and src[i - 1].isalpha() and src[i + 1:i + 2].isalpha():
            word = re.search(r"[A-Za-z]+$", src[max(0, i - 12):i])
            if word and word.group(0) not in _REGEX_KEYWORDS | {"import", "from", "default", "extends", "as", "export"}:
                i += 1  # JSX text: don't
                continue

        # --- strings ---
        if c in "\"'`":
            skipped_from = i
            triple = c * 3
            verbatim = ext == ".cs" and c == '"' and src[max(0, i - 2):i].endswith(("@", "@$", "$@"))
            if not verbatim and src.startswith(triple, i) and (
                ext in (".dart", ".groovy") or (c == '"' and not is_js and ext not in _C_EXTS | {".go", ".php"})
            ):
                end = src.find(triple, i + 3)
                if end < 0:
                    return None
                i = end + 3
                while i < n and src[i] == c:
                    i += 1
                prev = c
                continue
            if c == "`" and is_js:
                res = skip_template(i + 1)
                if res is None:
                    return None
                i, opened = res
                if opened:
                    frame = _Frame("${", i, i)
                    stack.append(frame)
                    template_depths.append(len(stack))
                    prev = "{"
                else:
                    prev = "`"
                continue
            if c == "`" and ext == ".go":
                end = src.find("`", i + 1)
                if end < 0:
                    return None
                i = end + 1
                prev = "`"
                continue
            if c == "`":
                skipped_from = -1
                i += 1  # Kotlin/Swift/Scala quoted identifier
                prev = "`"
                continue
            if verbatim:
                j = i + 1  # C# verbatim string: "" is an escaped quote
                while True:
                    j = src.find('"', j)
                    if j < 0:
                        return None
                    if src.startswith('""', j):
                        j += 2
                        continue
                    break
                i = j + 1
                prev = '"'
                continue
            if c == '"' and ext in (".cc", ".cpp", ".cxx", ".hpp", ".hh", ".h") and i and src[i - 1] == "R":
                m = re.compile(r'"([^()\\\s]{0,16})\(').match(src, i)
                end = src.find(f'){m.group(1)}"', m.end()) if m else -1
                if not m or end < 0:
                    return None
                i = end + len(m.group(1)) + 2
                prev = '"'
                continue
            if c == '"' and ext == ".rs":
                m = re.search(r"r(#*)$", src[max(0, i - 12):i])
                if m:
                    end = src.find('"' + m.group(1), i + 1)
                    if end < 0:
                        return None
                    i = end + 1 + len(m.group(1))
                    prev = '"'
                    continue
            if c == "'" and ext in (".rs", ".swift", ".scala", ".kt", ".kts"):
                # Rust lifetimes ('a) and Scala symbols are not quotes.
                m = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)|[^\\'\n])'").match(src, i)
                i = m.end() if m else i + 1
                prev = "'"
                continue
            if c == "'" and prev.isalnum() and i and src[i - 1].isalnum() and ext in (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"):
                i += 1  # C++14 digit separator: 1'000'000
                continue
            j = i + 1
            multiline = ext in (".php", ".rs")
            while j < n and src[j] != c:
                if src[j] == "\n" and not multiline:
                    return None  # unterminated string: we have lost track of the syntax
                j += 2 if src[j] == "\\" else 1
            if j >= n:
                return None
            i = j + 1
            prev = c
            continue

        jsx_tag = (i and src[i - 1] == "<") or (prev == "}" and src.startswith("/>", i))  # `</a>`, `x={1} />`
        if c == "/" and is_js and not jsx_tag:
            word = re.search(r"([A-Za-z_$][\w$]*)\s*$", src[max(0, i - 40):i])
            if prev == "" or prev in _REGEX_PRECEDERS or (word and word.group(1) in _REGEX_KEYWORDS):
                j, in_class = i + 1, False
                while j < n and (src[j] != "/" or in_class):
                    if src[j] == "\n":
                        return None
                    if src[j] == "\\":
                        j += 1
                    elif src[j] == "[":
                        in_class = True
                    elif src[j] == "]":
                        in_class = False
                    j += 1
                if j >= n:
                    return None
                i = j + 1
                prev = "/"
                continue

        # --- structure ---
        top = stack[-1]
        if c in "([":
            frame = _Frame(c, i, i + 1)
            before = re.search(r"([A-Za-z_$][\w$]*)\s*$", src[max(0, i - 80):i])
            frame.before = before.group(1) if before else ""
            stack.append(frame)
        elif c in ")]":
            if top.char != ("(" if c == ")" else "["):
                return None
            stack.pop()
            if c == ")":
                stack[-1].paren_word = top.before
        elif c == "{":
            owner = next(f for f in reversed(stack) if f.char in ("", "{", "${"))
            frame = _Frame("{", i, i + 1)
            is_literal = False
            header = ""
            if i - owner.stmt_start <= MAX_HEADER_CHARS:  # longer ones are data tables; their blocks stay unknown
                header = "".join(code[owner.stmt_start:i])
                frame.kind, is_literal = _classify_block(header, top, owner, prev, ext)
            frame.expression = is_literal or (ext in (".cs", ".dart") and _has_active_arrow(header))
            frame.trusted = owner.trusted and owner.kind == _CONTAINER
            frame.func_start = owner.stmt_start
            stack.append(frame)
        elif c == "}":
            if template_depths and len(stack) == template_depths[-1] and top.char == "${":
                stack.pop()
                template_depths.pop()
                res = skip_template(i + 1)
                if res is None:
                    return None
                i, opened = res
                if opened:
                    stack.append(_Frame("${", i, i))
                    template_depths.append(len(stack))
                    prev = "{"
                else:
                    prev = "`"
                continue
            if top.char != "{":
                return None
            end_statement(top, i, i)
            stack.pop()
            if top.kind == _FUNCTION and top.trusted:
                owner = next(f for f in reversed(stack) if f.char in ("", "{", "${"))
                start = _skip_separators("".join(code[top.func_start:top.pos]), 0) + top.func_start
                owner.pending.append((start, top.pos))
            if stack[-1].char in ("", "{", "${") and ext not in _NEWLINE_EXTS and not top.expression:
                # `Map<A, B[]> {`, `A(int x) : a{x}, b{x} {`, `new A {...}.Build()`: more of the same statement.
                after = re.compile(r"\s*(\S?)").match(src, i + 1)
                follows = after.group(1) if after else ""
                if not follows or follows not in ("{>[|&.=," if ext in _C_EXTS else "{>[|&.="):
                    end_statement(stack[-1], i, i + 1)
        elif c == ";" and top.char in ("", "{", "${"):
            end_statement(top, i, i + 1)
        elif c == "," and top.char in ("(", "["):
            top.paren_word = None
        elif c == "," and top.char == "{" and top.kind == _CONTAINER and top.expression:
            end_statement(top, i, i + 1)  # next entry of an object literal
        prev = c
        i += 1

    if len(stack) != 1 or template_depths:
        return None
    end_statement(root, max(len(src.rstrip()) - 1, 0), n)
    return spans


_NEXT_TOKEN_RE = re.compile(r"(?:\s|//[^\n]*|/\*.*?\*/)*(\w+|\S?)", re.DOTALL)
_CONTINUATION_WORDS = {"else", "catch", "finally", "yield", "match", "with", "extends", "implements", "where", "derives", "by"}


def _statement_ends_at_newline(src: str, code: list[str], newline: int, prev: str, frame: _Frame) -> bool:
    """A newline ends the current statement unless the next line clearly continues it."""
    line = "".join(code[max(frame.line_start, frame.stmt_start):newline]).lstrip()
    if not line or not (prev.isalnum() or prev in "_$)]}\"'`" or line.startswith("import ")):
        return False
    if line.startswith("@") and "{" not in line:
        return False  # decorators and annotations (often access checks) belong to the function below them
    nxt = _NEXT_TOKEN_RE.match(src, newline)
    token = nxt.group(1) if nxt else ""
    if token in _CONTINUATION_WORDS:
        return False
    return bool(token) and (token[0].isalnum() or token[0] in "_$@}\"'/#`*[")


def _skip_separators(src: str, pos: int) -> int:
    """Move past the punctuation that ended the previous statement, to where this one begins."""
    while pos < len(src) and (src[pos].isspace() or src[pos] in ",;)"):
        pos += 1
    return pos


def _has_active_arrow(head: str) -> bool:
    """True when `head` contains `=>` outside any closed `()`, `[]`, `{}` group and not before an assignment `=`."""
    i = len(head) - 1
    depth = 0
    while i >= 0:
        c = head[i]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if depth > 0:
                depth -= 1
        elif depth == 0:
            if c == ">" and i > 0 and head[i - 1] == "=":
                return True
            if (
                c == "="
                and (i == 0 or head[i - 1] not in "=!<>")
                and (i + 1 >= len(head) or head[i + 1] not in "=>")
            ):
                return False
            if c == ";":
                return False
        i -= 1
    return False


_BARE_CONTROL_END_RE = re.compile(r"\b(?:else|try|finally|do)\s*$")


def _classify_block(header: str, top: _Frame, owner: _Frame, prev: str, ext: str) -> tuple[str, bool]:
    """Decide what the `{` after `header` opens, and whether it is a plain object or array literal.

    When in doubt the answer is "unknown", which leads to the whole file.
    """
    head = header.strip()
    if _BARE_CONTROL_END_RE.search(head):
        return _UNKNOWN, False
    if _has_active_arrow(head) and (ext in _JS_EXTS or ext in (".cs", ".dart")):
        return _FUNCTION, False  # also `(q) => ({ run() {...} })`, where the object belongs to the function
    if head.endswith("=>"):
        return _UNKNOWN, False
    word = _FUNCTION_WORD.get(ext, r"\bfunction\b" if ext in _JS_EXTS else "")
    if word and re.search(word, head):
        return _FUNCTION, False
    if ext in _LITERAL_EXTS and (prev in "=([,:?" or re.search(r"\b(?:return|default)$", head)):
        return _CONTAINER, True
    if top is not owner:
        is_function = top.paren_word is not None and ext not in _FUNCTION_WORD
        return (_FUNCTION if is_function else _UNKNOWN), False
    is_container = bool(_CONTAINER_RE.search(head)) or (
        ext in (".kt", ".kts", ".scala") and bool(_OBJECT_RE.search(head))
    )
    if ext in _FUNCTION_WORD and is_container:
        return _CONTAINER, False  # no function keyword, so any parentheses belong to the type
    if owner.paren_word is None and is_container:
        return _CONTAINER, False
    if ext in _CODE_BLOCK_RE and _CODE_BLOCK_RE[ext].search(head):
        return _FUNCTION, False
    if owner.paren_word is None:
        return _UNKNOWN, False
    tail = head[head.rfind(")") + 1:]
    if "->" not in tail and _CONTAINER_RE.search(tail) and not re.search(rf"\b{_CONTAINER_WORDS}\s*$", tail):
        return _CONTAINER, False  # `@RequestMapping("/x") public class A {`
    if ext in _PRIMARY_CONSTRUCTOR_EXTS and _CONTAINER_WITH_PARENS_RE.search(head):
        return _CONTAINER, False
    if ext in _FUNCTION_WORD or owner.paren_word in _CONTROL_WORDS:
        return _UNKNOWN, False
    return _FUNCTION, False
