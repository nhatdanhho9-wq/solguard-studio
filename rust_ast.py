#!/usr/bin/env python3
"""Minimal stdlib Rust/Anchor structural parser for SolGuard (no external deps)."""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Tuple


def strip_comments_and_strings(source: str, keep_strings: bool = False) -> str:
    return _strip_literals(source, keep_strings)[0]


def _strip_literals(source: str, keep_strings: bool = False) -> tuple[str, bool]:
    """Mask comments and optionally literals, returning whether the lexer finished cleanly."""
    out: List[str] = []
    i = 0
    n = len(source)
    state = "code"  # code, line_comment, block_comment, string, char, raw_string
    block_depth = 0
    raw_hashes = 0
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if state == "line_comment":
            if ch == "\n":
                out.append("\n")
                state = "code"
            else:
                out.append(" ")
            i += 1
            continue

        if state == "block_comment":
            if ch == "/" and nxt == "*":
                out.append("  ")
                block_depth += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                out.append("  ")
                block_depth -= 1
                i += 2
                if block_depth == 0:
                    state = "code"
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue

        if state == "string":
            if ch == "\\":
                out.append(ch if keep_strings else " ")
                if i + 1 < n:
                    out.append(nxt if keep_strings else ("\n" if nxt == "\n" else " "))
                    i += 2
                else:
                    i += 1
                continue
            if ch == '"':
                out.append(ch if keep_strings else " ")
                state = "code"
                i += 1
                continue
            out.append(ch if keep_strings else ("\n" if ch == "\n" else " "))
            i += 1
            continue

        if state == "raw_string":
            # raw string ends with " followed by raw_hashes #'s
            if ch == '"':
                end = i + 1 + raw_hashes
                if source[i + 1:end] == "#" * raw_hashes:
                    out.append(source[i:end] if keep_strings else (" " * (1 + raw_hashes)))
                    i = end
                    state = "code"
                    continue
            out.append(ch if keep_strings else ("\n" if ch == "\n" else " "))
            i += 1
            continue

        if state == "char":
            # best-effort char literal stripping; avoid mistaking lifetimes like 'info
            if ch == "\\":
                out.append(ch if keep_strings else " ")
                if i + 1 < n:
                    out.append(nxt if keep_strings else " ")
                    i += 2
                else:
                    i += 1
                continue
            if ch == "'":
                out.append(ch if keep_strings else " ")
                state = "code"
                i += 1
                continue
            if ch == "\n":
                out.append("\n")
                state = "code"
                i += 1
                continue
            out.append(ch if keep_strings else " ")
            i += 1
            continue

        # code state
        prev = source[i - 1] if i > 0 else ""
        prev_is_ident = prev.isalnum() or prev == "_"
        # raw string start: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
        if ch in ("r", "b", "c") and not prev_is_ident:
            m = re.match(r'((?:b|c)?r)(#*)"', source[i:])
            if m:
                prefix, hashes = m.group(1), m.group(2)
                raw_hashes = len(hashes)
                span = len(prefix) + raw_hashes + 1
                out.append(source[i : i + span] if keep_strings else (" " * span))
                i += span
                state = "raw_string"
                continue
            # byte or C string literal: b"..." or c"..." (supports backslash escapes!)
            if ch in ("b", "c") and nxt == '"':
                out.append(source[i : i + 2] if keep_strings else "  ")
                i += 2
                state = "string"
                continue
            # byte char literal: b'a' or b'\n'
            if ch == "b" and nxt == "'":
                out.append(source[i : i + 2] if keep_strings else "  ")
                i += 2
                state = "char"
                continue
        if ch == "/" and nxt == "/":
            out.append("  ")
            state = "line_comment"
            i += 2
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            state = "block_comment"
            block_depth = 1
            i += 2
            continue
        if ch == '"':
            out.append(ch if keep_strings else " ")
            state = "string"
            i += 1
            continue
        if ch == "'":
            # Distinguish char literal ('a', '\n') from lifetime ('info)
            # Heuristic: char literal if next char is \ or a char followed by ' within short span
            j = i + 1
            is_char = False
            if j < n and source[j] == "\\":
                # likely '\n' style
                k = j + 1
                while k < n and source[k] != "\n" and k < j + 5:
                    if source[k] == "'":
                        is_char = True
                        break
                    k += 1
            elif j < n and source[j] != "\n":
                # look ahead for closing quote within 2 chars (e.g. 'a')
                if j + 1 < n and source[j + 1] == "'":
                    is_char = True
            if is_char:
                out.append(ch if keep_strings else " ")
                state = "char"
                i += 1
                continue
            out.append(ch)
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out), state in ("code", "line_comment")


# A conservative coverage check for the stdlib scanner. Check each top-level
# declaration against its actual terminator. Bodies remain the job of Rust syn.
_IDENT = r"(?:r#)?[^\W\d]\w*"
_PATH = rf"(?:::)?{_IDENT}(?:::{_IDENT})*"
_GENERIC = r"(?:\s*<[^;{}]+>)?"
_VISIBILITY = re.compile(r"^pub\b(?:\s*\([^)]*\))?\s*")
_BLOCK_ITEM = re.compile(
    rf"(?:struct|union|enum)\s+{_IDENT}{_GENERIC}(?:\s+where\s+.+)?"
    rf"|mod\s+{_IDENT}|(?:unsafe\s+)?(?:auto\s+)?trait\s+{_IDENT}{_GENERIC}(?:\s*(?::|where\b).+)?"
    rf"|(?:unsafe\s+)?impl\b{_GENERIC}\s*(?:!?{_PATH}{_GENERIC}\s+for\s+)?"
    rf"(?!for\b)(?:{_PATH}{_GENERIC}|\(.+\)|\[\s*.+\s*\])(?:\s+where\s+.+)?"
    rf"|(?:unsafe\s+)?extern|macro_rules!\s*{_IDENT}|{_PATH}\s*!"
)
_SEMI_ITEM = re.compile(
    rf"mod\s+{_IDENT}|struct\s+{_IDENT}{_GENERIC}(?:\s*\(.*\)(?:\s+where\s+.+)?)?"
    rf"|(?:type\s+{_IDENT}{_GENERIC}\s*|(?:const|static)\s+(?:mut\s+)?{_IDENT}\s*:\s*[^=]+)=\s*.+"
    rf"|use\s+(?:{_PATH}(?:\s+as\s+{_IDENT})?|(?:{_PATH}::)?(?:\*|\{{.+\}}))"
    rf"|extern\s+crate\s+{_IDENT}(?:\s+as\s+{_IDENT})?"
    rf"|(?:macro_rules!\s*{_IDENT}|{_PATH}\s*!)\s*(?:\(.*\)|\[.*\])"
)


_FN_PREFIX = re.compile(rf"(?:(?:async|const|unsafe|extern)\s+)*fn\s+{_IDENT}\s*")


def _valid_function_header(header: str) -> bool:
    """Find the end of this function's parameter list, including nested types."""
    prefix = _FN_PREFIX.match(header)
    if not prefix:
        return False
    rest = header[prefix.end():]
    if rest.startswith("<"):
        depth = 0
        for i, ch in enumerate(rest):
            if ch == "<":
                depth += 1
            elif ch == ">" and rest[i - 1] != "-":
                depth -= 1
                if not depth:
                    rest = rest[i + 1:].lstrip()
                    break
    if not rest.startswith("("):
        return False
    end = _find_matching_delim(rest, 0, "(", ")")
    if end < 0:
        return False
    tail = rest[end + 1:].strip()
    return _signature_tail_ok(tail)


_CONTAINER_HEADER = re.compile(
    rf"^(?:mod\s+{_IDENT}\b|(?:unsafe\s+)?(?:auto\s+)?trait\b|(?:unsafe\s+)?impl\b|(?:unsafe\s+)?extern\b)"
)
_OTHER_DECL = re.compile(
    rf"fn\s+{_IDENT}\b|struct\s+{_IDENT}\b|enum\s+{_IDENT}\b|union\s+{_IDENT}\b|"
    rf"mod\s+{_IDENT}\b|trait\s+{_IDENT}\b|type\s+{_IDENT}\b|use\s+{_IDENT}\b|extern\s+crate\b|"
    rf"macro_rules!"
)


def _depth0_has_decl(text: str) -> bool:
    """True when another item starts outside nested (), [], <>, and {}."""
    round_d = square_d = angle_d = curly_d = 0
    for index, ch in enumerate(text):
        if ch == "(":
            round_d += 1
        elif ch == ")":
            round_d = max(0, round_d - 1)
        elif ch == "[":
            square_d += 1
        elif ch == "]":
            square_d = max(0, square_d - 1)
        elif ch == "<":
            angle_d += 1
        elif ch == ">" and (index == 0 or text[index - 1] != "-"):
            angle_d = max(0, angle_d - 1)
        elif ch == "{":
            curly_d += 1
        elif ch == "}":
            curly_d = max(0, curly_d - 1)
        elif round_d == square_d == angle_d == curly_d == 0 and (
            index == 0 or not (text[index - 1].isalnum() or text[index - 1] == "_")
        ) and _OTHER_DECL.match(text, index):
            return True
    return False


def _signature_tail_ok(tail: str) -> bool:
    """Parameter lists may only be followed by `-> Type` and/or `where Clause`."""
    tail = tail.strip()
    if not tail:
        return True
    if not re.fullmatch(r"(?:->\s*\S(?:.*\S)?|where\s+\S(?:.*\S)?)(?:\s+where\s+\S(?:.*\S)?)?", tail):
        return False
    return not _depth0_has_decl(tail)


def _accept_semi_header(header: str) -> bool:
    """Reject a tuple struct whose first `)` leaves another declaration behind."""
    if _SEMI_ITEM.fullmatch(header) is None:
        return False
    match = re.match(rf"struct\s+{_IDENT}\b", header)
    if not match:
        return True
    rest = header[match.end():].lstrip()
    if rest.startswith("<"):
        depth = 0
        closed = False
        for index, ch in enumerate(rest):
            if ch == "<":
                depth += 1
            elif ch == ">" and (index == 0 or rest[index - 1] != "-"):
                depth -= 1
                if depth == 0:
                    rest = rest[index + 1:].lstrip()
                    closed = True
                    break
        if not closed:
            return False
    if not rest.startswith("("):
        return True
    end = _find_matching_delim(rest, 0, "(", ")")
    if end < 0:
        return False
    return _signature_tail_ok(rest[end + 1:])


def _scope_problem(source: str, clean: str, complete: bool) -> str:
    if not complete or "\ufffd" in source or "\0" in source:
        return "incomplete literal, comment or invalid encoding"
    stack = []
    pairs = {")": "(", "]": "[", "}": "{"}
    start = items = 0
    pending_attribute = False
    problem = "no complete Rust declaration recognized"
    for match in re.finditer(r"[][{}();]", clean):
        token = match[0]
        if token in "([{":
            stack.append((token, match.start()))
            continue
        if token in pairs:
            if not stack:
                return "mismatched Rust delimiters"
            opening, pos = stack.pop()
            if opening != pairs[token]:
                return "mismatched Rust delimiters"
        if stack:
            continue
        if token == "]" and clean[start:pos].strip() in ("#", "#!"):
            pending_attribute = True
            start = match.end()
            continue
        if token not in "};":
            continue
        end = pos if token == "}" else match.start()
        header = " ".join(clean[start:end].split())
        header = _VISIBILITY.sub("", header)
        if token == "}":
            if header.startswith(("use ", "use{")) or (header.startswith(("const ", "static ")) and "=" in header):
                # Group imports and block initializers end at a semicolon.
                continue
            if not (_valid_function_header(header) or _BLOCK_ITEM.fullmatch(header)):
                return problem
            body_end = match.start()
            body_clean = clean[pos + 1:body_end]
            # `mod` / `impl` / `trait` / `extern` bodies are declarations, not expressions.
            if _CONTAINER_HEADER.match(header) and body_clean.strip():
                inner = _scope_problem(source[pos + 1:body_end], body_clean, complete)
                if inner:
                    return inner
        else:
            if not header and items and not pending_attribute:
                if strip_comments_and_strings(source[start:end], keep_strings=True).strip():
                    return problem
                start = match.end()
                continue
            if header.startswith(("const ", "static ")) and header.endswith("="):
                # A string/character initializer was blanked by the lexer.
                value = source[clean.rfind("=", start, end) + 1:end]
                if strip_comments_and_strings(value, keep_strings=True).strip():
                    header += " literal"
            if not _accept_semi_header(header):
                return problem
        pending_attribute = False
        items += 1
        start = match.end()
    if stack:
        return "unclosed Rust delimiters"
    if not items or pending_attribute or strip_comments_and_strings(source[start:], keep_strings=True).strip():
        return problem
    for match in re.finditer(r"\blet\s+(?:mut\s+)?\w+\s*=(\s*);", clean):
        # Literals are blanked out in clean, so check the original span for a value.
        if not strip_comments_and_strings(source[match.start(1):match.end(1)], keep_strings=True).strip():
            return "missing initializer"
    return ""


def _line_starts(source: str) -> List[int]:
    starts = [0]
    for i, ch in enumerate(source):
        if ch == "\n":
            starts.append(i + 1)
    return starts


def _offset_to_line(starts: List[int], offset: int) -> int:
    # 1-indexed
    lo, hi = 0, len(starts) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        if starts[mid] <= offset:
            lo = mid + 1
        else:
            hi = mid - 1
    return hi + 1


def _find_matching_delim(source: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Return index of matching close_ch for open_ch at open_idx, or -1."""
    depth = 0
    i = open_idx
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _find_matching_brace(source: str, open_idx: int) -> int:
    """Return index of matching '}' for '{' at open_idx, or -1."""
    return _find_matching_delim(source, open_idx, "{", "}")


def _split_top_level_commas(s: str, *, expressions: bool = False) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    depth_round = depth_square = depth_angle = depth_curly = 0
    masked = strip_comments_and_strings(s) if expressions else s
    for i, ch in enumerate(masked):
        if ch == "(":
            depth_round += 1
        elif ch == ")":
            depth_round = max(0, depth_round - 1)
        elif ch == "[":
            depth_square += 1
        elif ch == "]":
            depth_square = max(0, depth_square - 1)
        elif ch == "<" and (not expressions or depth_angle or masked.endswith("::", 0, i)):
            # An ordinary comparison in an account constraint opens no type arguments.
            depth_angle += 1
        elif ch == ">":
            depth_angle = max(0, depth_angle - 1)
        elif ch == "{":
            depth_curly += 1
        elif ch == "}":
            depth_curly = max(0, depth_curly - 1)
        if ch == "," and depth_round == depth_square == depth_angle == depth_curly == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(s[i])
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_account_attr_args(attr_text: str) -> Dict[str, Any]:
    """Parse inside of #[account(...)] into flags and key=value pairs (raw strings)."""
    # attr_text is content inside parens
    items = _split_top_level_commas(attr_text, expressions=True)
    flags: List[str] = []
    kv: Dict[str, str] = {}
    constraints: List[str] = []
    has_ones: List[str] = []
    addresses: List[str] = []
    for it in items:
        if not it:
            continue
        m = re.match(r'^([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)\s*=\s*(.*)$', it, re.S)
        if m:
            key = m.group(1)
            val = m.group(2).strip()
            kv[key] = val
            if key == "constraint":
                constraints.append(val)
            elif key == "has_one":
                has_ones.append(val)
            elif key == "address":
                addresses.append(val)
        else:
            flags.append(it.strip())
    return {
        "flags": flags,
        "kv": kv,
        "constraints": constraints,
        "has_ones": has_ones,
        "addresses": addresses,
        "raw": attr_text.strip(),
    }


def extract_accounts_structs(source: str) -> List[Dict[str, Any]]:
    """Extract Anchor #[derive(Accounts)] structs with parsed fields and attrs."""
    clean = strip_comments_and_strings(source)
    no_comments = strip_comments_and_strings(source, keep_strings=True)
    raw_lines = source.splitlines()
    starts = _line_starts(clean)
    structs: List[Dict[str, Any]] = []
    pos = 0
    for dm in re.finditer(r"#\[derive\([^]]*\bAccounts\b[^]]*\)\]", clean):
        if dm.start() < pos:
            continue
        cursor = dm.end()
        # skip whitespace and intervening attributes (e.g. #[instruction(...)])
        while cursor < len(clean):
            ws = re.match(r"\s+", clean[cursor:])
            if ws:
                cursor += ws.end()
                continue
            if clean[cursor : cursor + 2] == "#[":
                close_b = _find_matching_delim(clean, cursor + 1, "[", "]")
                if close_b == -1:
                    break
                cursor = close_b + 1
                continue
            break
        sm = re.match(r"pub(?:\([^)]*\))?\s+struct\s+(\w+)\s*(?:<[^>{}]*>)?\s*(?:where\s+[^{]+)?\{", clean[cursor:], re.S)
        if not sm:
            continue
        name = sm.group(1)
        struct_line = _offset_to_line(starts, cursor)
        open_idx = cursor + sm.end() - 1
        close_idx = _find_matching_brace(clean, open_idx)
        if close_idx == -1:
            continue
        body_clean = clean[open_idx + 1 : close_idx]
        body_lit = no_comments[open_idx + 1 : close_idx]
        body_start_line = _offset_to_line(starts, open_idx + 1)
        fields = _parse_struct_fields(body_clean, body_lit, body_start_line, raw_lines)
        structs.append({
            "name": name,
            "line": struct_line,
            "end_line": _offset_to_line(starts, close_idx),
            "fields": fields,
        })
        pos = close_idx + 1
    return structs


def _parse_struct_fields(
    body: str,
    body_lit: str,
    body_start_line: int,
    raw_lines: List[str],
) -> List[Dict[str, Any]]:
    """Parse fields inside a struct body, supporting multi-line and inline #[account(...)] attrs."""
    body_starts = _line_starts(body)
    n = len(body)
    fields: List[Dict[str, Any]] = []
    pending_attrs: List[Dict[str, Any]] = []
    first_attr_line: int | None = None
    prev_field_end_line = body_start_line - 1
    pos = 0

    while pos < n:
        # Skip whitespace and trailing commas between fields
        while pos < n and body[pos] in " \t\r\n,":
            pos += 1
        if pos >= n:
            break

        # Attribute: #[...] (may be multi-line or inline right before a field)
        if body[pos : pos + 2] == "#[":
            attr_line = body_start_line + _offset_to_line(body_starts, pos) - 1
            if first_attr_line is None:
                first_attr_line = attr_line
            close_b = _find_matching_delim(body, pos + 1, "[", "]")
            if close_b == -1:
                break
            attr_lit = body_lit[pos : close_b + 1].strip()
            am = re.match(r"^#\[\s*account\s*\((.*)\)\s*\]$", attr_lit, re.S)
            if am:
                pending_attrs.append(_parse_account_attr_args(am.group(1)))
            pos = close_b + 1
            continue

        # Field declaration: [pub[(...)]] name : Type[,]
        fm = re.match(r"(?:pub(?:\([^)]*\))?\s+)?([A-Za-z_]\w*)\s*:", body[pos:])
        if fm:
            field_line = body_start_line + _offset_to_line(body_starts, pos) - 1
            fname = fm.group(1)
            t_start = pos + fm.end()
            j = t_start
            angle = round_d = square = curly = 0
            while j < n:
                ch = body[j]
                if ch == "<":
                    angle += 1
                elif ch == ">":
                    if angle > 0:
                        angle -= 1
                elif ch == "(":
                    round_d += 1
                elif ch == ")":
                    if round_d > 0:
                        round_d -= 1
                elif ch == "[":
                    square += 1
                elif ch == "]":
                    if square > 0:
                        square -= 1
                elif ch == "{":
                    curly += 1
                elif ch == "}":
                    if curly > 0:
                        curly -= 1
                elif ch == "," and angle == round_d == square == curly == 0:
                    break
                j += 1
            ftype = " ".join(body[t_start:j].split()).strip().rstrip(",")
            field_end_off = max(pos, j - 1)
            field_end_line = body_start_line + _offset_to_line(body_starts, field_end_off) - 1
            raw_line = raw_lines[field_line - 1] if 0 <= field_line - 1 < len(raw_lines) else body[pos:j]
            header_start = max(0, prev_field_end_line)
            header_end = max(header_start, field_line - 1)
            has_check_comment = any(
                ln.strip().startswith("///") and ("CHECK:" in ln or "CHECK " in ln)
                for ln in raw_lines[header_start:header_end]
            )
            fields.append({
                "name": fname,
                "ty": ftype,
                "line": field_line,
                "attr_start_line": first_attr_line or field_line,
                "has_check_comment": has_check_comment,
                "raw": raw_line.strip(),
                "attrs": list(pending_attrs),
            })
            pending_attrs = []
            first_attr_line = None
            prev_field_end_line = field_end_line
            pos = j + 1 if (j < n and body[j] == ",") else j
            continue

        # Unknown token inside struct body: advance to next line or comma safely
        nxt_nl = body.find("\n", pos)
        nxt_cm = body.find(",", pos)
        cands = [x for x in (nxt_nl, nxt_cm) if x != -1]
        pos = (min(cands) + 1) if cands else n
    return fields


def extract_functions(source: str) -> List[Dict[str, Any]]:
    """Extract pub fn blocks (including generics & nested param parens) with params, body span, and line numbers."""
    clean = strip_comments_and_strings(source)
    starts = _line_starts(clean)
    funcs: List[Dict[str, Any]] = []
    for m in re.finditer(r"\bpub(?:\([^)]*\))?\s+(?:async\s+)?fn\s+(\w+)\s*(?:<[^>{}]*>)?\s*\(", clean):
        name = m.group(1)
        paren_open = m.end() - 1
        paren_close = _find_matching_delim(clean, paren_open, "(", ")")
        if paren_close == -1:
            continue
        params_raw = clean[paren_open + 1 : paren_close]
        # scan forward from paren_close + 1 to opening '{' (allowing -> RetType and where clauses, but abort on ';')
        tail = clean[paren_close + 1 :]
        tm = re.match(r"\s*(?:->\s*[^{;]+)?(?:\s*where\s+[^{;]+)?\{", tail, re.S)
        if not tm:
            continue
        open_idx = paren_close + 1 + tm.end() - 1
        close_idx = _find_matching_brace(clean, open_idx)
        if close_idx == -1:
            continue
        body = clean[open_idx + 1 : close_idx]
        start_line = _offset_to_line(starts, m.start())
        end_line = _offset_to_line(starts, close_idx)
        params = _parse_fn_params(params_raw)
        funcs.append({
            "name": name,
            "params": params,
            "body": body,
            "start_line": start_line,
            "end_line": end_line,
        })
    return funcs


def _parse_fn_params(params_raw: str) -> List[Dict[str, str]]:
    params: List[Dict[str, str]] = []
    for part in _split_top_level_commas(params_raw):
        part = part.strip()
        if not part:
            continue
        # handle patterns like mut ctx: Context<Foo>, amount: u64
        m = re.match(r"(?:mut\s+)?(\w+)\s*:\s*(.+)", part, re.S)
        if m:
            params.append({"name": m.group(1), "ty": m.group(2).strip()})
        else:
            params.append({"name": part, "ty": ""})
    return params


def extract_cpi_calls(source: str) -> List[Dict[str, Any]]:
    """Find CPI/invoke/token call sites with line numbers."""
    clean = strip_comments_and_strings(source)
    starts = _line_starts(clean)
    calls: List[Dict[str, Any]] = []
    patterns = [
        ("invoke_signed", r"\binvoke_signed\s*\("),
        ("invoke", r"\binvoke\s*\("),
        ("transfer_checked", r"\btransfer_checked\s*\("),
        ("transfer", r"\b(?:token::transfer|transfer)\s*\("),
        ("mint_to", r"\bmint_to\s*\("),
        ("burn", r"\bburn\s*\("),
        ("set_authority", r"\bset_authority\s*\("),
        ("set_transfer_hook", r"\b(?:set_transfer_hook|initialize_transfer_hook|initialize_permanent_delegate|mint_to_checked|transfer_checked_with_fee)\s*\("),
        ("CpiContext::new_with_signer", r"\bCpiContext::new_with_signer\s*\("),
        ("CpiContext::new", r"\bCpiContext::new\s*\("),
    ]
    for kind, pat in patterns:
        for m in re.finditer(pat, clean):
            line = _offset_to_line(starts, m.start())
            # grab a small snippet window
            snippet = clean[m.start(): m.start() + 220]
            calls.append({"kind": kind, "line": line, "snippet": snippet})
    # sort and dedupe by (kind,line)
    calls.sort(key=lambda x: (x["line"], x["kind"]))
    uniq = []
    seen = set()
    for c in calls:
        k = (c["kind"], c["line"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(c)
    return uniq


def extract_pda_seeds(source: str) -> List[Dict[str, Any]]:
    """Extract seeds = [...] occurrences (usually in #[account]) with line numbers and preserved literals."""
    clean = strip_comments_and_strings(source)
    no_comments = strip_comments_and_strings(source, keep_strings=True)
    starts = _line_starts(clean)
    results = []
    for m in re.finditer(r"\bseeds\s*=\s*\[", clean):
        # find matching ]
        end = _find_matching_delim(clean, m.end() - 1, "[", "]")
        if end == -1:
            continue
        seed_text = no_comments[m.end():end].strip()
        line = _offset_to_line(starts, m.start())
        window_start = max(0, m.start() - 200)
        window_end = min(len(clean), end + 200)
        window = clean[window_start:window_end]
        has_bump = bool(re.search(r"\bbump\b\s*(=|,|\)|@)", window))
        results.append({"seeds": seed_text, "line": line, "has_bump": has_bump, "window": window})
    return results


def collect_project_sources(path: str) -> tuple[Dict[str, str], List[str]]:
    """Take one UTF-8 snapshot for CLI and editor scans, including coverage gaps."""
    base = os.path.abspath(path)
    files: Dict[str, str] = {}
    warnings: List[str] = []

    def relative(full: str) -> str:
        return os.path.relpath(full, base).replace(os.sep, "/")

    def walk_error(error: OSError) -> None:
        warnings.append(f"{relative(error.filename or base)} — could not read directory.")

    def read(full: str, name: str) -> None:
        if os.path.islink(full) or not os.path.isfile(full):
            warnings.append(f"{name} — skipped symbolic link or non-regular source.")
            return
        try:
            with open(full, encoding="utf-8") as stream:
                files[name] = stream.read()
        except (OSError, UnicodeError):
            warnings.append(f"{name} — could not read Rust source as UTF-8.")

    if not os.path.isdir(base):
        read(base, os.path.basename(base))
        return files, warnings
    skip = {"target", ".git", "node_modules", ".anchor", ".venv", "__pycache__", "dist", "build"}
    for root, dirs, names in os.walk(base, onerror=walk_error):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for directory in list(dirs):
            full = os.path.join(root, directory)
            if os.path.islink(full):
                warnings.append(f"{relative(full)} — skipped directory symlink.")
                dirs.remove(directory)
        for name in sorted(names):
            full = os.path.join(root, name)
            # os.walk lists a broken directory symlink as a file, not a directory.
            if os.path.islink(full) and not name.endswith(".rs") and "." not in name and name not in skip:
                warnings.append(f"{relative(full)} — skipped directory symlink.")
                continue
            if name.endswith(".rs"):
                read(full, relative(full))
    return files, warnings


def scan_project_dir(path: str) -> Dict[str, str]:
    """Return a complete mapping or fail if the caller cannot consume warnings."""
    files, warnings = collect_project_sources(path)
    if warnings:
        raise OSError(" ".join(warnings))
    return files


def parse_source(source: str, filename: str = "lib.rs") -> Dict[str, Any]:
    """Parse a single Rust source into structural components."""
    clean, complete = _strip_literals(source)
    return {
        "scope_problem": _scope_problem(source, clean, complete),
        "filename": filename,
        "source": source,
        "clean": clean,
        "lines": source.splitlines(),
        "clean_lines": clean.splitlines(),
        "accounts_structs": extract_accounts_structs(source),
        "functions": extract_functions(source),
        "cpi_calls": extract_cpi_calls(source),
        "pda_seeds": extract_pda_seeds(source),
    }
