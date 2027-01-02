#!/usr/bin/env python3
"""SolGuard Studio v2.0 — Deterministic Rust Patch Suggester & Attack-Path Metadata.

Generates line-accurate unified diffs, GitHub PR ```suggestion``` blocks, VS Code quick-fix
edits, and structured Attack-Path / Account-Constraint explanations for SolGuard findings.
Zero external dependencies (Python 3 stdlib only).
"""
from __future__ import annotations

import difflib
import re
from typing import Any, Dict, List, Optional, Tuple


# Structured Attack-Path & Account-Constraint taxonomy per rule (educational / defensive)
ATTACK_PATH_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "SOL-001": {
        "constraint_category": "Signer Verification",
        "missing_constraint": "Signer<'info> or #[account(signer)]",
        "exploit_steps": [
            "Attacker crafts a transaction passing the victim's authority Pubkey as a non-signing account.",
            "Anchor deserializes AccountInfo/UncheckedAccount without checking AccountInfo.is_signer.",
            "Instruction trusts the unverified authority key and executes privileged state changes or withdrawals.",
        ],
        "state_impact": "Complete bypass of privileged access control (unauthorized fund drain or config takeover).",
        "mitigation": "Change the authority field type to `Signer<'info>` or enforce `#[account(signer)]`.",
    },
    "SOL-002": {
        "constraint_category": "Account Ownership / Relational Binding",
        "missing_constraint": "has_one = <authority>, seeds = [...], bump, or constraint = ...",
        "exploit_steps": [
            "Attacker signs with their own wallet while passing another user's mutable Account<'info, T>.",
            "Anchor validates type discriminator and mutability, but never verifies the account belongs to the signer.",
            "Instruction mutates or drains the victim's state account using the attacker's valid signature.",
        ],
        "state_impact": "Cross-user account substitution and unauthorized state mutation.",
        "mitigation": "Bind the mutable state account with `has_one = authority` or canonical PDA `seeds = [...], bump`.",
    },
    "SOL-003": {
        "constraint_category": "Checked Financial Arithmetic",
        "missing_constraint": "checked_add / checked_sub / checked_mul + overflow-checks = true",
        "exploit_steps": [
            "Attacker supplies a boundary amount (e.g., amount > balance or near u64::MAX).",
            "In Solana release SBF builds without overflow-checks, raw +/-/* wraps silently modulo 2^64.",
            "Balance underflows to ~u64::MAX or fee/debt wraps to 0, breaking protocol accounting invariants.",
        ],
        "state_impact": "Infinite mint/withdrawal via integer underflow or accounting bypass via overflow.",
        "mitigation": "Replace raw `+`, `-`, `*` with `.checked_add()`, `.checked_sub()`, `.checked_mul()` + `.ok_or(...)?`.",
    },
    "SOL-004": {
        "constraint_category": "CPI Target Program Identity",
        "missing_constraint": "Program<'info, ExpectedProgram> or #[account(address = ...)]",
        "exploit_steps": [
            "Attacker deploys a malicious lookalike program that returns Ok(()) without moving tokens.",
            "Attacker passes their fake program ID into the untyped AccountInfo/UncheckedAccount program slot.",
            "Instruction invokes the spoofed program, falsely believes transfer/burn succeeded, and credits attacker state.",
        ],
        "state_impact": "Arbitrary CPI execution / fake token transfer credit / protocol insolvency.",
        "mitigation": "Type the CPI target as `Program<'info, Token>` (or `Interface<'info, TokenInterface>`) and use Anchor `CpiContext`.",
    },
    "SOL-005": {
        "constraint_category": "Canonical PDA Derivation",
        "missing_constraint": "Pubkey::find_program_address or Anchor seeds = [...], bump",
        "exploit_steps": [
            "Attacker supplies a valid non-canonical bump seed (< canonical bump) accepted by create_program_address.",
            "Program derives an alternate PDA distinct from the canonical entity PDA.",
            "Attacker creates shadow/duplicate positions to bypass per-user limits, cooldowns, or locks.",
        ],
        "state_impact": "Duplicate entity PDAs bypassing uniqueness invariants and per-account rate/debt caps.",
        "mitigation": "Use Anchor `#[account(seeds = [...], bump)]` or `Pubkey::find_program_address` and persist the canonical bump.",
    },
    "SOL-006": {
        "constraint_category": "Safe Account Closure (Anti-Revival)",
        "missing_constraint": "#[account(mut, close = destination)]",
        "exploit_steps": [
            "Instruction drains account lamports to 0 manually without wiping data or writing CLOSED_ACCOUNT_DISCRIMINATOR.",
            "In the same transaction, attacker appends a trailing SystemProgram::transfer refunding rent-exempt lamports.",
            "Solana runtime retains the account with stale balance/state data intact for replay in subsequent transactions.",
        ],
        "state_impact": "Same-transaction account revival / double-claim or replay of closed state.",
        "mitigation": "Use Anchor's declarative `#[account(mut, close = destination)]` constraint.",
    },
    "SOL-007": {
        "constraint_category": "Account Type & Safety Invariant",
        "missing_constraint": "Typed Account<'info, T> / Signer / Program or `/// CHECK:` invariant",
        "exploit_steps": [
            "Attacker passes an arbitrary account (wrong owner, wrong discriminator, or uninitialized account).",
            "Untyped AccountInfo/UncheckedAccount skips Anchor's automatic owner and 8-byte discriminator checks.",
            "Downstream deserialization or key checks operate on attacker-forged bytes (type cosplay / owner spoofing).",
        ],
        "state_impact": "Type cosplay, arbitrary data spoofing, or unaudited trust boundary.",
        "mitigation": "Prefer typed `Account<'info, T>`, `Signer<'info>`, or `Program<'info, P>`, or enforce explicit checks with `/// CHECK:`.",
    },
    "SOL-008": {
        "constraint_category": "Token-2022 Extension & Program Safety",
        "missing_constraint": "Interface<'info, TokenInterface> + extension authority validation",
        "exploit_steps": [
            "Malicious mint enables Token-2022 PermanentDelegate or TransferHook without protocol validation.",
            "Protocol accepts the mint or executes CPI with untyped token_program account.",
            "Delegate seizes pooled vault tokens or hook blocks withdrawals / executes unexpected callback logic.",
        ],
        "state_impact": "Vault token seizure via PermanentDelegate, DoS via malicious TransferHook, or spoofed token CPI.",
        "mitigation": "Use `Interface<'info, TokenInterface>` and explicitly reject or whitelist PermanentDelegate/TransferHook extensions.",
    },
    "SOL-009": {
        "constraint_category": "CPI Signer Seed & Target Integrity",
        "missing_constraint": "Typed Program<'info, T> + canonical stored PDA bump in signer seeds",
        "exploit_steps": [
            "Attacker supplies manipulated seed/bump parameters or an untyped CPI target program.",
            "Instruction invokes `CpiContext::new_with_signer` / `invoke_signed`, forwarding PDA signature authority.",
            "Malicious target program or unintended PDA signs unauthorized downstream CPIs on behalf of the protocol.",
        ],
        "state_impact": "Delegated PDA authority hijacking across cross-program boundaries.",
        "mitigation": "Bind CPI target with `Program<'info, T>` and construct signer seeds solely from validated canonical PDA state.",
    },
    "SOL-010": {
        "constraint_category": "PDA Bump & Seed Scoping",
        "missing_constraint": "Canonical `bump` constraint + authority-scoped unique seed namespace",
        "exploit_steps": [
            "PDA declares `seeds = [...]` without `bump` or without scoping seeds to a unique user/authority key.",
            "Multiple users or instructions resolve to the same shared PDA signer or accept non-canonical bumps.",
            "One user authorizes withdrawals from a shared vault/pool PDA holding another user's funds.",
        ],
        "state_impact": "Cross-user PDA collision or shared-authority pool drain.",
        "mitigation": "Include unique domain prefix + authority/mint key in `seeds = [...]` and enforce `bump = state.bump`.",
    },
    "SOL-011": {
        "constraint_category": "Duplicate Mutable Account Isolation",
        "missing_constraint": "constraint = account_a.key() != account_b.key()",
        "exploit_steps": [
            "Attacker passes the same account Pubkey for both `from` and `to` mutable accounts.",
            "Instruction mutates both deserialized structs independently and serializes the last write back.",
            "Self-transfer doubles balances or corrupts accounting deltas.",
        ],
        "state_impact": "Balance inflation or accounting corruption via aliased mutable accounts.",
        "mitigation": "Enforce `#[account(mut, constraint = from.key() != to.key())]` on same-type mutable accounts.",
    },
    "SOL-012": {
        "constraint_category": "Re-Initialization Guard",
        "missing_constraint": "#[account(init, payer = ..., space = ...)]",
        "exploit_steps": [
            "Instruction initializes account state manually without checking discriminator or initialized flag.",
            "Attacker re-invokes initialization on an already-active vault/config account.",
            "Existing authority and balances are overwritten with attacker-controlled values.",
        ],
        "state_impact": "Takeover of existing protocol accounts via re-initialization.",
        "mitigation": "Use Anchor's `#[account(init, payer = ..., space = ...)]` constraint (never `init_if_needed` on authority state).",
    },
    "SOL-013": {
        "constraint_category": "Sysvar Address Verification",
        "missing_constraint": "Sysvar<'info, Clock/Rent/Instructions> or #[account(address = sysvar::...::ID)]",
        "exploit_steps": [
            "Instruction accepts a sysvar as raw AccountInfo without checking the canonical sysvar Pubkey.",
            "Attacker passes a forged account containing crafted timestamp/rent/instruction bytes.",
            "Time locks, oracle staleness checks, or flash-loan introspection checks are bypassed.",
        ],
        "state_impact": "Bypass of timelocks, fee calculations, or instruction-introspection guards.",
        "mitigation": "Use Anchor's typed `Sysvar<'info, T>` or `#[account(address = anchor_lang::solana_program::sysvar::...::ID)]`.",
    },
}


FIELD_LINE_RE = re.compile(
    r"^(?P<indent>\s*)(?P<vis>(?:pub(?:\([^)]*\))?\s+)?)(?P<name>[A-Za-z_]\w*)\s*:\s*(?P<ftype>[^=;{}/\n]*?[^\s,=;{}/\n])(?P<trail>\s*,?\s*(?://.*)?)$"
)
COMPOUND_ARITH_RE = re.compile(
    r"^(?P<indent>\s*)(?P<lhs>[A-Za-z_][\w.]*|\*\*(?P<account>[A-Za-z_][\w.]*)\.lamports\.borrow_mut\(\))\s*(?P<op>\+=|-=|\*=|/=)\s*(?P<rhs>[^;]+);(?P<trail>.*)$"
)
BIN_ARITH_RE = re.compile(
    r"^(?P<indent>\s*)(?P<prefix>(?:let\s+(?:mut\s+)?)?[A-Za-z_][\w.]*\s*=\s*)(?P<left>[A-Za-z_][\w.()]*)\s+(?P<op>[+\-*/])\s+(?P<right>[^;]+);(?P<trail>.*)$"
)
CREATE_PDA_RE = re.compile(
    r"^(?P<indent>\s*)(?P<prefix>.*?)Pubkey::create_program_address\s*\((?P<args>.*)\)(?P<suffix>.*)$"
)


def _split_inline_attrs(line: str) -> Tuple[str, str, str]:
    """Split a struct field line into (indent, inline_attrs_prefix, field_rest).

    Handles nested brackets/parens inside `#[account(mut, seeds = [b"vault"])]`
    as well as string/byte literals so inline attributes never confuse field matching.
    """
    n = len(line)
    i = 0
    while i < n and line[i] in (" ", "\t"):
        i += 1
    indent = line[:i]
    attr_start = i
    while i + 1 < n and line[i] == "#" and line[i + 1] == "[":
        depth = 0
        j = i + 1
        in_str = False
        esc = False
        while j < n:
            ch = line[j]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        j += 1
                        break
            j += 1
        if depth != 0:
            break
        while j < n and line[j] in (" ", "\t"):
            j += 1
        i = j
    return indent, line[attr_start:i], line[i:]


def _parse_field_line(line: str) -> Optional[Dict[str, str]]:
    """Parse a Rust struct field line, supporting optional inline `#[...]` attributes."""
    indent, inline_attrs, rest = _split_inline_attrs(line)
    m = FIELD_LINE_RE.match(rest)
    if not m:
        return None
    return {
        "indent": indent,
        "inline_attrs": inline_attrs,
        "vis": m.group("vis"),
        "name": m.group("name"),
        "ftype": m.group("ftype"),
        "trail": m.group("trail"),
    }


def _inject_inline_account_constraint(line: str, extra: str) -> Optional[str]:
    """Merge `, <extra>` into an inline `#[account(...)]` attribute on `line` if present."""
    indent, inline_attrs, rest = _split_inline_attrs(line)
    if not inline_attrs or "#[account(" not in inline_attrs:
        return None
    start = inline_attrs.find("#[account(")
    depth = 0
    in_str = False
    esc = False
    close_idx = -1
    for j in range(start + 1, len(inline_attrs)):
        ch = inline_attrs[j]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    close_idx = j
                    break
    if close_idx <= 0 or inline_attrs[close_idx - 1] != ")":
        return None
    inner = inline_attrs[start + len("#[account(") : close_idx - 1].strip()
    sep = " " if inner.endswith(",") else ", " if inner else ""
    new_attrs = (
        inline_attrs[: close_idx - 1]
        + f"{sep}{extra}"
        + inline_attrs[close_idx - 1 :]
    )
    return f"{indent}{new_attrs}{rest}"


def _enclosing_struct_bounds(lines: List[str], line_idx0: int) -> Tuple[int, int]:
    """Return (start_idx, end_idx_exclusive) scoped to the enclosing Rust struct body."""
    s = line_idx0
    while s > 0 and line_idx0 - s <= 40:
        if "{" in lines[s] and re.search(r"\bstruct\b", lines[s]):
            break
        if lines[s].strip().startswith("}"):
            s += 1
            break
        s -= 1
    e = line_idx0 + 1
    while e < len(lines) and e - line_idx0 <= 40:
        if lines[e].strip().startswith("}"):
            break
        e += 1
    return max(0, s), min(len(lines), e)


def _detect_signer_field_near_line(lines: List[str], line_idx0: int) -> str:
    """Scan the enclosing #[derive(Accounts)] struct for a Signer/authority field name."""
    start, end = _enclosing_struct_bounds(lines, line_idx0)
    candidates: List[str] = []
    for ln in lines[start:end]:
        mf = _parse_field_line(ln)
        if not mf:
            continue
        name = mf["name"]
        ftype = mf["ftype"]
        if "Signer" in ftype:
            return name
        if re.search(r"(authority|owner|admin|payer|user)", name, re.I):
            candidates.append(name)
    return candidates[0] if candidates else "authority"


def _find_preceding_account_attr(lines: List[str], field_idx0: int) -> Optional[Tuple[int, int]]:
    """Locate immediately preceding #[account(...)] span (inclusive 0-based indices) above a field."""
    idx = field_idx0 - 1
    while idx >= 0 and (lines[idx].strip() == "" or lines[idx].strip().startswith("///") or lines[idx].strip().startswith("//")):
        idx -= 1
    if idx < 0:
        return None
    if not lines[idx].strip().endswith(")]") and not lines[idx].strip().startswith("#[account"):
        return None
    end_idx = idx
    while idx >= 0:
        stripped = lines[idx].strip()
        if stripped.startswith("#[account("):
            return (idx, end_idx)
        if stripped.startswith("#[") and not stripped.startswith("#[account"):
            return None
        if stripped.endswith("{") or stripped.endswith(";") or stripped.endswith(","):
            if idx != end_idx and "#[account" not in stripped:
                # Could be multi-line attribute body line ending with comma
                pass
        idx -= 1
        if end_idx - idx > 20:
            return None
    return None


def _patch_sol001(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    mf = _parse_field_line(orig)
    if mf and re.search(r"(AccountInfo|UncheckedAccount)", mf["ftype"]):
        new_type = re.sub(
            r"(?:[\w:]+::)?(?:AccountInfo|UncheckedAccount)\s*<([^>]+)>",
            r"Signer<\1>",
            mf["ftype"],
        )
        patched = f"{mf['indent']}{mf['inline_attrs']}{mf['vis']}{mf['name']}: {new_type}{mf['trail']}"
        return idx0, idx0, [patched], "high", f"Enforce Anchor `Signer<'info>` on `{mf['name']}`."
    indent = re.match(r"^\s*", orig).group(0)
    return idx0, idx0, [f"{indent}#[account(signer)]", orig], "medium", "Add `#[account(signer)]` constraint on authority field."


def _is_raw_account_type(ty: str) -> bool:
    return "Signer" not in ty and bool(re.search(r"\b(?:AccountInfo|UncheckedAccount)\b", ty))


def _promote_raw_authority(
    lines: List[str],
    fields: List[Dict[str, Any]],
    start: int,
    end: int,
    binding: List[str],
    signer_name: str,
) -> Optional[Tuple[int, int, List[str], str, str]]:
    """Put the Signer rewrite in the same edit as has_one when that account is still raw."""
    raw = next(
        (f for f in fields if f["name"] == signer_name and _is_raw_account_type(str(f.get("ty", "")))),
        None,
    )
    if raw is None:
        return None
    auth_idx = int(raw["line"]) - 1
    if auth_idx < 0 or auth_idx >= len(lines) or start <= auth_idx <= end:
        return None
    lo = min(start, auth_idx)
    hi = max(end, auth_idx)
    chunk = lines[lo : hi + 1]
    rel_s = start - lo
    rel_e = end - lo
    chunk = chunk[:rel_s] + list(binding) + chunk[rel_e + 1 :]
    delta = len(binding) - (end - start + 1)
    auth_rel = (auth_idx - lo + delta) if auth_idx > end else (auth_idx - lo)
    if auth_rel < 0 or auth_rel >= len(chunk):
        return None
    rewritten = re.sub(
        r"\b(?:AccountInfo|UncheckedAccount)\s*<\s*([^>]+)\s*>",
        r"Signer<\1>",
        chunk[auth_rel],
        count=1,
    )
    if rewritten == chunk[auth_rel]:
        return None
    chunk[auth_rel] = rewritten
    summary = f"Add `has_one = {signer_name}` and change `{signer_name}` to `Signer<'info>`."
    return lo, hi, chunk, "medium", summary


def _promote_raw_authority_only(
    lines: List[str],
    fields: List[Dict[str, Any]],
    signer_name: str,
) -> Optional[Tuple[int, int, List[str], str, str]]:
    """Promote raw AccountInfo/UncheckedAccount to Signer when has_one is already present."""
    raw = next(
        (f for f in fields if f["name"] == signer_name and _is_raw_account_type(str(f.get("ty", "")))),
        None,
    )
    if raw is None:
        return None
    auth_idx = int(raw["line"]) - 1
    if auth_idx < 0 or auth_idx >= len(lines):
        return None
    rewritten = re.sub(
        r"\b(?:AccountInfo|UncheckedAccount)\s*<\s*([^>]+)\s*>",
        r"Signer<\1>",
        lines[auth_idx],
        count=1,
    )
    if rewritten == lines[auth_idx]:
        return None
    summary = (
        f"Change `{signer_name}` to `Signer<'info>` so existing "
        f"`has_one = {signer_name}` enforces signature verification."
    )
    return auth_idx, auth_idx, [rewritten], "medium", summary


def _field_account_attr_text(lines: List[str], idx0: int) -> str:
    """Return the raw inline or immediately preceding #[account(...)] attribute text for idx0."""
    orig = lines[idx0]
    if "#[account(" in orig:
        _, inline_attrs, _ = _split_inline_attrs(orig)
        if "#[account(" in inline_attrs:
            return inline_attrs
    attr_span = _find_preceding_account_attr(lines, idx0)
    if attr_span:
        s_idx, e_idx = attr_span
        return "\n".join(lines[s_idx : e_idx + 1])
    return ""


def _attr_has_one_for(attr_text: str, signer: str) -> bool:
    from rust_ast import strip_comments_and_strings

    if not attr_text:
        return False
    clean = strip_comments_and_strings(attr_text)
    return bool(re.search(rf"\bhas_one\s*=\s*{re.escape(signer)}\b", clean))


def _patch_sol002(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    from rust_ast import extract_accounts_structs, strip_comments_and_strings

    manual = (idx0, idx0, [], "low", "Review the state key and add its signing account before binding ownership.")
    source = "\n".join(lines)
    context = next((st for st in extract_accounts_structs(source)
                    if st["line"] <= idx0 + 1 <= st["end_line"]), None)
    if not context:
        return manual
    attr_text = _field_account_attr_text(lines, idx0)
    if attr_text and re.search(r"\binit_if_needed\b", strip_comments_and_strings(attr_text)):
        return (
            idx0,
            idx0,
            [],
            "low",
            "Bind `init_if_needed` account with signer-scoped PDA `seeds = [..., <signer>.key().as_ref()], bump` or replace with `init`.",
        )
    fields = [f for f in context["fields"] if f["line"] != idx0 + 1]
    signer = next((f["name"] for f in fields if re.search(r"\bSigner\s*<", f["ty"])
                   or any("signer" in a["flags"] for a in f["attrs"])), None)
    if signer:
        if _attr_has_one_for(attr_text, signer):
            return manual
        return _bind_sol002(lines, idx0, signer)
    if any(f["name"] == "authority" for f in fields):
        if _attr_has_one_for(attr_text, "authority"):
            promoted_only = _promote_raw_authority_only(lines, fields, "authority")
            if promoted_only:
                return promoted_only
            return manual
        start, end, binding, _, _ = _bind_sol002(lines, idx0, "authority")
        promoted = _promote_raw_authority(lines, fields, start, end, binding, "authority")
        if promoted:
            return promoted
        return (start, end, binding, "medium",
                "Bind has_one = authority. Also require the existing authority account to sign.")

    # Adding an instruction account changes the client contract. Only offer
    # this edit when the state actually stores a matching public key.
    field = _parse_field_line(lines[idx0])
    if not field:
        return manual
    account = re.fullmatch(r"Account\s*<\s*('\w+)\s*,\s*(\w+)\s*>", field["ftype"])
    if not account:
        return manual
    lifetime, state = account.groups()
    if field["name"] == "authority":
        return manual
    bodies = re.findall(rf"\bstruct\s+{state}\s*\{{([^{{}}]*)\}}", strip_comments_and_strings(source))
    if len(bodies) != 1 or not re.search(r"\bauthority\s*:\s*Pubkey\s*(?:,|$)", bodies[0]):
        return manual
    start, end, binding, _, _ = _bind_sol002(lines, idx0, "authority")
    declaration = f"{field['indent']}pub authority: Signer<{lifetime}>,"
    return (start, end, [declaration, *binding], "medium",
            "Add the authority signer and has_one = authority. Update clients to pass the new signer.")


def _bind_sol002(lines: List[str], idx0: int, signer: str) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    if "#[account(" in orig and not _attr_has_one_for(orig, signer):
        merged = _inject_inline_account_constraint(orig, f"has_one = {signer}")
        if merged:
            return idx0, idx0, [merged], "high", f"Bind mutable account to `{signer}` via `has_one = {signer}`."
    attr_span = _find_preceding_account_attr(lines, idx0)
    if attr_span:
        s_idx, e_idx = attr_span
        block = list(lines[s_idx : e_idx + 1])
        joined = "\n".join(block)
        if not _attr_has_one_for(joined, signer):
            if s_idx == e_idx:
                patched_line = re.sub(r",?\s*\)\]\s*$", f", has_one = {signer})]", block[0])
                return s_idx, e_idx, [patched_line], "high", f"Bind mutable account to `{signer}` via `has_one = {signer}`."
            if len(block) > 1:
                prev_raw = block[-2]
                prev_code = prev_raw.split("//", 1)[0].rstrip()
                if prev_code and not prev_code.endswith((",", "(")):
                    comment = prev_raw[len(prev_code) :]
                    block[-2] = f"{prev_code},{comment}"
            indent = re.match(r"^\s*", block[e_idx - s_idx - 1] if len(block) > 1 else block[0]).group(0)
            block.insert(-1, f"{indent}has_one = {signer},")
            return s_idx, e_idx, block, "high", f"Add `has_one = {signer}` to existing `#[account(...)]` block."
    indent = re.match(r"^\s*", orig).group(0)
    return (
        idx0,
        idx0,
        [f"{indent}#[account(mut, has_one = {signer})]", orig],
        "medium",
        f"Insert `#[account(mut, has_one = {signer})]` ownership binding.",
    )


def _patch_sol003(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    op_map = {
        "+": "checked_add",
        "-": "checked_sub",
        "*": "checked_mul",
        "/": "checked_div",
        "+=": "checked_add",
        "-=": "checked_sub",
        "*=": "checked_mul",
        "/=": "checked_div",
    }
    m_comp = COMPOUND_ARITH_RE.match(orig)
    if m_comp:
        method = op_map[m_comp.group("op")]
        lhs = m_comp.group("lhs")
        rhs = m_comp.group("rhs").strip()
        account = m_comp.group("account")
        value = f"{account}.lamports()" if account else lhs
        patched = f"{m_comp.group('indent')}{lhs} = {value}.{method}({rhs}).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;{m_comp.group('trail')}"
        return idx0, idx0, [patched], "high", f"Replace unchecked `{m_comp.group('op')}` with `.{method}().ok_or(...)?`."

    m_bin = BIN_ARITH_RE.match(orig)
    if m_bin:
        method = op_map[m_bin.group("op")]
        left = m_bin.group("left").strip()
        right = m_bin.group("right").strip()
        patched = f"{m_bin.group('indent')}{m_bin.group('prefix')}{left}.{method}({right}).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;{m_bin.group('trail')}"
        return idx0, idx0, [patched], "high", f"Replace unchecked `{m_bin.group('op')}` with `.{method}().ok_or(...)?`."

    indent = re.match(r"^\s*", orig).group(0)
    return (
        idx0,
        idx0,
        [f"{indent}// SolGuard fix: replace raw arithmetic with .checked_add/.checked_sub/.checked_mul/.checked_div + .ok_or(...)?", orig],
        "low",
        "Use checked arithmetic with explicit error propagation.",
    )


def _patch_sol004(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    mf = _parse_field_line(orig)
    if mf and re.search(r"(AccountInfo|UncheckedAccount)", mf["ftype"]):
        target_prog = "System" if "system" in mf["name"].lower() else "Token"
        new_type = re.sub(
            r"(?:[\w:]+::)?(?:AccountInfo|UncheckedAccount)\s*<([^>]+)>",
            rf"Program<\1, {target_prog}>",
            mf["ftype"],
        )
        patched = f"{mf['indent']}{mf['inline_attrs']}{mf['vis']}{mf['name']}: {new_type}{mf['trail']}"
        return idx0, idx0, [patched], "high", f"Type CPI program field `{mf['name']}` as `Program<'info, {target_prog}>`."
    indent = re.match(r"^\s*", orig).group(0)
    return (
        idx0,
        idx0,
        [
            f"{indent}require_keys_eq!(ix.program_id, expected_program::ID, ErrorCode::InvalidProgram);",
            orig,
        ],
        "medium",
        "Verify CPI target program_id before raw invoke() or switch to typed Anchor CpiContext.",
    )


def _split_top_level_args(text: str) -> List[str]:
    parts: List[str] = []
    depth = 0
    in_str = False
    esc = False
    start = 0
    for i, ch in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                parts.append(text[start:i].strip())
                start = i + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _patch_sol005(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    if "Pubkey::create_program_address" in orig:
        s_idx = idx0
        if s_idx > 0 and re.match(r"^\s*let\s+(?:mut\s+)?[A-Za-z_]\w*\s*=\s*$", lines[s_idx - 1]):
            s_idx -= 1
        e_idx = idx0
        depth = 0
        seen_open = False
        in_str = False
        esc = False
        for li in range(idx0, min(len(lines), idx0 + 8)):
            ln = lines[li]
            start_col = ln.find("create_program_address") if li == idx0 else 0
            for ch in ln[max(0, start_col) :]:
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_str = False
                else:
                    if ch == '"':
                        in_str = True
                    elif ch == "(":
                        depth += 1
                        seen_open = True
                    elif ch == ")":
                        depth -= 1
                        if seen_open and depth == 0:
                            e_idx = li
                            break
            if seen_open and depth == 0:
                break

        joined = " ".join(ln.strip() for ln in lines[s_idx : e_idx + 1])
        indent = re.match(r"^\s*", lines[s_idx]).group(0)
        m_var = re.match(r"^let\s+(?:mut\s+)?(?P<var>[A-Za-z_]\w*)\s*=", joined)
        var_name = m_var.group("var") if m_var else "expected_pda"

        seeds_expr = "seeds"
        prog_expr = "ctx.program_id"
        bump_var = "bump"
        call_pos = joined.find("Pubkey::create_program_address")
        open_p = joined.find("(", call_pos)
        if open_p != -1:
            d = 0
            close_p = -1
            for k in range(open_p, len(joined)):
                if joined[k] == "(":
                    d += 1
                elif joined[k] == ")":
                    d -= 1
                    if d == 0:
                        close_p = k
                        break
            if close_p > open_p:
                args = _split_top_level_args(joined[open_p + 1 : close_p])
                if len(args) >= 2:
                    raw_seeds, prog_expr = args[0], args[1]
                    m_bump = re.search(r",\s*&\[\s*([A-Za-z_][\w.]*)\s*\]\s*\]\s*$", raw_seeds)
                    if m_bump:
                        bump_var = m_bump.group(1)
                        seeds_expr = raw_seeds[: m_bump.start()] + "]"
                    else:
                        seeds_expr = raw_seeds
        patched = f"{indent}let ({var_name}, canonical_bump) = Pubkey::find_program_address({seeds_expr}, {prog_expr});"
        return (
            s_idx,
            e_idx,
            [
                patched,
                f"{indent}require_eq!({bump_var}, canonical_bump, ErrorCode::NonCanonicalBump);",
            ],
            "high" if seeds_expr != "seeds" else "medium",
            "Replace `create_program_address` with canonical `find_program_address` + bump check.",
        )
    indent = re.match(r"^\s*", orig).group(0)
    return idx0, idx0, [f"{indent}// Use Pubkey::find_program_address or Anchor `seeds = [...], bump`.", orig], "low", "Use canonical PDA derivation."


def _patch_sol006(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    indent = re.match(r"^\s*", orig).group(0)
    return (
        idx0,
        idx0,
        [
            f"{indent}// SolGuard fix: prefer #[account(mut, close = destination)] on the Accounts struct.",
            f"{indent}// If closing manually, zero data & assign to system_program::ID + realloc(0, false) to block revival.",
            orig,
            f"{indent}vault_info.assign(&anchor_lang::solana_program::system_program::ID);",
            f"{indent}vault_info.realloc(0, false)?;",
        ],
        "medium",
        "Assign closed account to System Program and realloc(0, false) (or use `#[account(mut, close = destination)]`).",
    )


def _patch_sol007(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    mf = _parse_field_line(orig)
    indent = mf["indent"] if mf else re.match(r"^\s*", orig).group(0)
    name = mf["name"] if mf else "account"
    return (
        idx0,
        idx0,
        [
            f"{indent}/// CHECK: `{name}` owner, discriminator, and address invariants verified explicitly.",
            orig,
        ],
        "medium",
        f"Document and enforce safety invariant with `/// CHECK:` (or replace `{name}` with typed `Account<'info, T>`).",
    )


def _patch_sol008(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    mf = _parse_field_line(orig)
    if mf and re.search(r"(AccountInfo|UncheckedAccount)", mf["ftype"]):
        new_type = re.sub(
            r"(?:[\w:]+::)?(?:AccountInfo|UncheckedAccount)\s*<([^>]+)>",
            r"Interface<\1, TokenInterface>",
            mf["ftype"],
        )
        patched = f"{mf['indent']}{mf['inline_attrs']}{mf['vis']}{mf['name']}: {new_type}{mf['trail']}"
        return idx0, idx0, [patched], "high", "Type Token-2022 program account as `Interface<'info, TokenInterface>`."
    indent = re.match(r"^\s*", orig).group(0)
    return (
        idx0,
        idx0,
        [
            f"{indent}require_keys_eq!(ctx.accounts.token_program.key(), anchor_spl::token_2022::ID, ErrorCode::InvalidTokenProgram);",
            orig,
        ],
        "medium",
        "Validate Token-2022 program ID and extension authority before CPI/extension handling.",
    )


def _patch_sol009(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    indent = re.match(r"^\s*", orig).group(0)
    return (
        idx0,
        idx0,
        [
            f"{indent}// SolGuard fix: validate CPI target via Program<'info, T> & derive signer_seeds from stored canonical state.bump",
            orig,
        ],
        "medium",
        "Restrict CPI signer propagation to typed Program<'info, T> and stored canonical PDA bump.",
    )


def _patch_sol010(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    signer = _detect_signer_field_near_line(lines, idx0)
    if "seeds" in orig and "bump" not in orig:
        merged = _inject_inline_account_constraint(orig, "bump")
        if merged:
            return idx0, idx0, [merged], "high", "Add canonical `bump` constraint to PDA `seeds = [...]` declaration."
        patched = re.sub(r"\)\]\s*$", ", bump)]", orig)
        if patched != orig:
            return idx0, idx0, [patched], "high", "Add canonical `bump` constraint to PDA `seeds = [...]` declaration."
    attr_span = _find_preceding_account_attr(lines, idx0)
    if attr_span:
        s_idx, e_idx = attr_span
        block = list(lines[s_idx : e_idx + 1])
        joined = "\n".join(block)
        if "bump" not in joined:
            if s_idx == e_idx:
                patched = re.sub(r"\)\]\s*$", ", bump)]", block[0])
                return s_idx, e_idx, [patched], "high", "Add canonical `bump` constraint to PDA `#[account(...)]`."
            indent = re.match(r"^\s*", block[0]).group(0) + "    "
            block.insert(-1, f"{indent}bump,")
            return s_idx, e_idx, block, "high", "Add canonical `bump` to multi-line PDA `#[account(...)]`."
    indent = re.match(r"^\s*", orig).group(0)
    return (
        idx0,
        idx0,
        [f"{indent}#[account(seeds = [b\"vault\", {signer}.key().as_ref()], bump)]", orig],
        "medium",
        f"Scope PDA seeds with `{signer}.key().as_ref()` and enforce canonical `bump`.",
    )


def _patch_sol011(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    mf = _parse_field_line(orig)
    field_a = mf["name"] if mf else "account_a"
    target_inner = None
    if mf:
        inner_m = re.search(r"Account\s*<[^,>]+,\s*([^>]+)>", mf["ftype"])
        if inner_m:
            target_inner = inner_m.group(1).strip()

    # Locate the duplicate mutable sibling field of the same account type in the enclosing struct
    field_b = None
    start, end = _enclosing_struct_bounds(lines, idx0)
    for i in range(start, end):
        if i == idx0:
            continue
        sm = _parse_field_line(lines[i])
        if not sm or sm["name"] == field_a:
            continue
        if target_inner:
            s_inner = re.search(r"Account\s*<[^,>]+,\s*([^>]+)>", sm["ftype"])
            if s_inner and s_inner.group(1).strip() == target_inner:
                field_b = sm["name"]
                break
        elif "Account<" in sm["ftype"]:
            field_b = sm["name"]
            break
    other = field_b or "other_account"
    constraint_expr = f"constraint = {field_a}.key() != {other}.key()"

    if "#[account(" in orig and f"{field_a}.key()" not in orig and f"{other}.key()" not in orig:
        merged = _inject_inline_account_constraint(orig, constraint_expr)
        if merged:
            return idx0, idx0, [merged], "high", f"Enforce non-aliasing `{constraint_expr}` between `{field_a}` and `{other}`."

    attr_span = _find_preceding_account_attr(lines, idx0)
    if attr_span:
        s_idx, e_idx = attr_span
        block = list(lines[s_idx : e_idx + 1])
        joined = "\n".join(block)
        if f"{field_a}.key()" not in joined and f"{other}.key()" not in joined:
            if s_idx == e_idx:
                patched_line = re.sub(r"\)\]\s*$", f", {constraint_expr})]", block[0])
                return s_idx, e_idx, [patched_line], "high", f"Enforce non-aliasing `{constraint_expr}` between `{field_a}` and `{other}`."
            indent = re.match(r"^\s*", block[e_idx - s_idx - 1] if len(block) > 1 else block[0]).group(0)
            block.insert(-1, f"{indent}{constraint_expr},")
            return s_idx, e_idx, block, "high", f"Add `{constraint_expr}` to multi-line `#[account(...)]` block."
    indent = re.match(r"^\s*", orig).group(0)
    return (
        idx0,
        idx0,
        [f"{indent}#[account(mut, {constraint_expr})]", orig],
        "high",
        f"Enforce `{constraint_expr}` to prevent duplicate mutable account aliasing.",
    )


def _split_top_level_attr_clauses(inner: str) -> List[str]:
    """Split top-level comma-separated clauses inside `#[account(...)]`."""
    clauses: List[str] = []
    buf: List[str] = []
    depth = 0
    in_str = False
    esc = False
    for ch in inner:
        if in_str:
            buf.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            clauses.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        clauses.append("".join(buf))
    return clauses


def _rewrite_init_if_needed_block(block: List[str]) -> Optional[List[str]]:
    """Replace `init_if_needed` with strict `init` and drop redundant `mut` inside `#[account(...)]`."""
    from rust_ast import strip_comments_and_strings

    joined = "\n".join(block)
    clean_joined = strip_comments_and_strings(joined)
    if not re.search(r"\binit_if_needed\b", clean_joined):
        return None

    # Locate the #[account(...)] span containing init_if_needed.
    search_pos = 0
    while True:
        start = joined.find("#[account(", search_pos)
        if start == -1:
            return None
        depth = 0
        in_str = False
        esc = False
        close_idx = -1
        for j in range(start + 1, len(joined)):
            ch = joined[j]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        close_idx = j
                        break
        if close_idx <= 0 or joined[close_idx - 1] != ")":
            return None
        inner = joined[start + len("#[account(") : close_idx - 1]
        if not re.search(r"\binit_if_needed\b", strip_comments_and_strings(inner)):
            search_pos = close_idx + 1
            continue

        if "\n" not in inner:
            clauses = _split_top_level_attr_clauses(inner)
            kept: List[str] = []
            for raw_clause in clauses:
                tok = strip_comments_and_strings(raw_clause).strip()
                if not tok:
                    continue
                if tok == "mut":
                    continue
                if tok == "init_if_needed":
                    raw_clause = re.sub(r"\binit_if_needed\b", "init", raw_clause, count=1)
                kept.append(raw_clause.strip())
            rebuilt = joined[: start + len("#[account(")] + ", ".join(kept) + joined[close_idx - 1 :]
            return rebuilt.splitlines()

        # Multi-line #[account(\n ... \n)]: preserve line layout and comments cleanly.
        prefix = joined[: start + len("#[account(")]
        suffix = joined[close_idx - 1 :]
        out_lines: List[str] = []
        inner_lines = inner.splitlines(keepends=True)
        for seg in inner_lines:
            clean_seg = strip_comments_and_strings(seg).strip().rstrip(",").strip()
            if clean_seg == "mut":
                continue
            seg_fixed = re.sub(r"\bmut\s*,\s*", "", seg) if re.search(r"(?:^|[(,\s])mut\s*,", strip_comments_and_strings(seg)) else seg
            seg_fixed = re.sub(r",\s*mut(?=\s*(?:,|\)|$))", "", seg_fixed) if re.search(r",\s*mut(?=\s*(?:,|\)|$))", strip_comments_and_strings(seg_fixed)) else seg_fixed
            seg_fixed = re.sub(r"\binit_if_needed\b", "init", seg_fixed)
            out_lines.append(seg_fixed)
        rebuilt = prefix + "".join(out_lines) + suffix
        return rebuilt.splitlines()


def _detect_struct_init_flag(lines: List[str], type_name: str) -> str:
    """Return `discriminator` if `struct <type_name>` defines `discriminator: bool` without `is_initialized`."""
    from rust_ast import strip_comments_and_strings

    if not type_name:
        return "is_initialized"
    clean = strip_comments_and_strings("\n".join(lines))
    bodies = re.findall(rf"\bstruct\s+{re.escape(type_name)}\s*\{{([^{{}}]*)\}}", clean)
    if len(bodies) == 1:
        body = bodies[0]
        if re.search(r"\bdiscriminator\s*:\s*bool\b", body) and not re.search(r"\bis_initialized\b", body):
            return "discriminator"
    return "is_initialized"


def _find_inverted_init_guard(lines: List[str], idx0: int, var_name: str) -> Optional[Tuple[int, str, str]]:
    """Locate a nearby inverted re-init check (`if !var.flag` or `require!(var.flag, ...)`) after `idx0`."""
    from rust_ast import strip_comments_and_strings

    var_re = re.escape(var_name)
    limit = min(len(lines), idx0 + 6)
    for k in range(idx0 + 1, limit):
        raw = lines[k]
        clean = strip_comments_and_strings(raw)
        if not clean.strip():
            continue
        # `if !user.discriminator { return Err(...); }`
        m_if_not = re.search(rf"\bif\s+!\s*({var_re}\.(?:is_initialized|discriminator))\b", clean)
        if m_if_not:
            window = "\n".join(strip_comments_and_strings(x) for x in lines[k : min(len(lines), k + 5)])
            if "return Err" in window or "err!(" in window:
                expr = m_if_not.group(1)
                fixed = re.sub(rf"(\bif\s+)!\s*({re.escape(expr)}\b)", r"\1\2", raw, count=1)
                if fixed != raw:
                    return k, fixed, expr
        # `if user.discriminator == false { return Err(...); }`
        m_if_eq = re.search(rf"\bif\s+({var_re}\.(?:is_initialized|discriminator))\s*==\s*false\b", clean)
        if m_if_eq:
            window = "\n".join(strip_comments_and_strings(x) for x in lines[k : min(len(lines), k + 5)])
            if "return Err" in window or "err!(" in window:
                expr = m_if_eq.group(1)
                fixed = re.sub(rf"(\bif\s+{re.escape(expr)}\s*==\s*)false\b", r"\1true", raw, count=1)
                if fixed != raw:
                    return k, fixed, expr
        # `require!(user.is_initialized, Err)` -> `require!(!user.is_initialized, Err)`
        m_req = re.search(rf"\brequire!\s*\(\s*({var_re}\.(?:is_initialized|discriminator))\s*,", clean)
        if m_req:
            expr = m_req.group(1)
            fixed = re.sub(rf"(\brequire!\s*\(\s*)({re.escape(expr)}\s*,)", r"\1!\2", raw, count=1)
            if fixed != raw:
                return k, fixed, expr
    return None


def _patch_sol012(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    indent = re.match(r"^\s*", orig).group(0)
    mf = _parse_field_line(orig)

    # 1. SOL-012B: `#[account(init_if_needed, ...)]` inline, preceding, or on idx0 itself.
    if mf and "#[account(" in mf["inline_attrs"]:
        rewritten = _rewrite_init_if_needed_block([orig])
        if rewritten:
            return (
                idx0,
                idx0,
                rewritten,
                "medium",
                f"Replace `init_if_needed` with strict `init` on `{mf['name']}` (or verify `require!(!state.is_initialized, ...)` before mutating state).",
            )
    if mf:
        attr_span = _find_preceding_account_attr(lines, idx0)
        if attr_span:
            s_idx, e_idx = attr_span
            rewritten = _rewrite_init_if_needed_block(list(lines[s_idx : e_idx + 1]))
            if rewritten:
                return (
                    s_idx,
                    e_idx,
                    rewritten,
                    "medium",
                    f"Replace `init_if_needed` with strict `init` on `{mf['name']}` (or verify `require!(!state.is_initialized, ...)` before mutating state).",
                )
    if not mf and "#[account(" in orig:
        rewritten = _rewrite_init_if_needed_block([orig])
        if rewritten:
            return (
                idx0,
                idx0,
                rewritten,
                "medium",
                "Replace `init_if_needed` with strict `init` (or verify `require!(!state.is_initialized, ...)` before mutating state).",
            )

    # 2. Raw AccountInfo / UncheckedAccount field -> Anchor `#[account(init, ...)]`
    if mf and re.search(r"(AccountInfo|UncheckedAccount)", mf["ftype"]):
        name = mf["name"]
        type_guess = "".join(part.capitalize() for part in name.split("_")) or "State"
        patched = f"{mf['indent']}{mf['vis']}{name}: Account<'info, {type_guess}>{mf['trail']}"
        return (
            idx0,
            idx0,
            [
                f"{mf['indent']}#[account(init, payer = authority, space = 8 + std::mem::size_of::<{type_guess}>())]",
                patched,
            ],
            "high",
            f"Use Anchor `#[account(init, ...)]` on `{name}` to prevent account re-initialization.",
        )

    # 3. Any other typed struct field (without `init_if_needed`) -> manual guidance, never emit statements inside a struct.
    if mf:
        return (
            idx0,
            idx0,
            [],
            "low",
            f"Guard `{mf['name']}` against re-initialization with strict `#[account(init, ...)]` or an explicit `!{mf['name']}.is_initialized` check.",
        )

    # 4. SOL-012A: Manual Borsh try_from_slice handler rewrite.
    m_let = re.match(r"^\s*let\s+(?:mut\s+)?(?P<var>[A-Za-z_]\w*)\s*=\s*(?P<ty>[A-Za-z_]\w*)?", orig)
    var_name = m_let.group("var") if m_let else "account_state"
    ty_name = (m_let.group("ty") or "") if m_let else ""

    inverted = _find_inverted_init_guard(lines, idx0, var_name)
    if inverted:
        guard_idx, fixed_guard, expr = inverted
        return (
            guard_idx,
            guard_idx,
            [fixed_guard],
            "high",
            f"Fix inverted re-initialization guard polarity on `{expr}` so already-initialized accounts return `Err`.",
        )

    flag = _detect_struct_init_flag(lines, ty_name)
    return (
        idx0,
        idx0,
        [
            orig,
            f"{indent}if {var_name}.{flag} {{",
            f"{indent}    return Err(anchor_lang::solana_program::program_error::ProgramError::AccountAlreadyInitialized.into());",
            f"{indent}}}",
            f"{indent}{var_name}.{flag} = true;",
        ],
        "high",
        f"Reject already-initialized `{var_name}` accounts (or migrate to Anchor `#[account(init, ...)]`).",
    )


def _patch_sol013(lines: List[str], idx0: int) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    mf = _parse_field_line(orig)
    if mf and re.search(r"(AccountInfo|UncheckedAccount)", mf["ftype"]):
        fname = mf["name"]
        lname = fname.lower()
        indent = mf["indent"]
        if "instruction" in lname or "ix_sysvar" in lname:
            merged = _inject_inline_account_constraint(
                orig, "address = anchor_lang::solana_program::sysvar::instructions::ID"
            )
            if merged:
                return (
                    idx0,
                    idx0,
                    [f"{indent}/// CHECK: Verified canonical Instructions sysvar address.", merged],
                    "high",
                    f"Pin `{fname}` to canonical `sysvar::instructions::ID`.",
                )
            return (
                idx0,
                idx0,
                [
                    f"{indent}/// CHECK: Verified canonical Instructions sysvar address.",
                    f"{indent}#[account(address = anchor_lang::solana_program::sysvar::instructions::ID)]",
                    orig,
                ],
                "high",
                f"Pin `{fname}` to canonical `sysvar::instructions::ID`.",
            )
        if "slot_hash" in lname:
            merged = _inject_inline_account_constraint(
                orig, "address = anchor_lang::solana_program::sysvar::slot_hashes::ID"
            )
            if merged:
                return (
                    idx0,
                    idx0,
                    [f"{indent}/// CHECK: Verified canonical SlotHashes sysvar address.", merged],
                    "high",
                    f"Pin `{fname}` to canonical `sysvar::slot_hashes::ID`.",
                )
            return (
                idx0,
                idx0,
                [
                    f"{indent}/// CHECK: Verified canonical SlotHashes sysvar address.",
                    f"{indent}#[account(address = anchor_lang::solana_program::sysvar::slot_hashes::ID)]",
                    orig,
                ],
                "high",
                f"Pin `{fname}` to canonical `sysvar::slot_hashes::ID`.",
            )
        sysvar_type = "Rent"
        if "clock" in lname:
            sysvar_type = "Clock"
        elif "epoch" in lname:
            sysvar_type = "EpochSchedule"
        elif "stake" in lname:
            sysvar_type = "StakeHistory"
        elif "fee" in lname:
            sysvar_type = "Fees"
        new_type = re.sub(
            r"(?:[\w:]+::)?(?:AccountInfo|UncheckedAccount)\s*<([^>]+)>",
            rf"Sysvar<\1, {sysvar_type}>",
            mf["ftype"],
        )
        patched = f"{indent}{mf['inline_attrs']}{mf['vis']}{fname}: {new_type}{mf['trail']}"
        return (
            idx0,
            idx0,
            [patched],
            "high",
            f"Replace raw `{fname}` `AccountInfo` with typed Anchor `Sysvar<'info, {sysvar_type}>`.",
        )

    indent = re.match(r"^\s*", orig).group(0)
    return (
        idx0,
        idx0,
        [
            f"{indent}require_keys_eq!(sysvar_account.key(), anchor_lang::solana_program::sysvar::rent::ID, ErrorCode::InvalidSysvar);",
            orig,
        ],
        "medium",
        "Verify canonical Solana sysvar Pubkey before trusting sysvar account data.",
    )


def _patch_generic(lines: List[str], idx0: int, finding: Dict[str, Any]) -> Tuple[int, int, List[str], str, str]:
    orig = lines[idx0]
    indent = re.match(r"^\s*", orig).group(0)
    fix_hint = str(finding.get("fix") or "Apply Anchor account constraint validation.").strip()
    return idx0, idx0, [f"{indent}// SolGuard fix ({finding.get('rule_id', 'SOL')}): {fix_hint}", orig], "low", fix_hint


PATCHERS = {
    "SOL-001": _patch_sol001,
    "SOL-002": _patch_sol002,
    "SOL-003": _patch_sol003,
    "SOL-004": _patch_sol004,
    "SOL-005": _patch_sol005,
    "SOL-006": _patch_sol006,
    "SOL-007": _patch_sol007,
    "SOL-008": _patch_sol008,
    "SOL-009": _patch_sol009,
    "SOL-010": _patch_sol010,
    "SOL-011": _patch_sol011,
    "SOL-012": _patch_sol012,
    "SOL-013": _patch_sol013,
}


_STRUCT_NAME_RE = re.compile(r"\bstruct\s+([A-Za-z_]\w*)")
_FN_NAME_RE = re.compile(r"\bfn\s+([A-Za-z_]\w*)")
_CTX_STRUCT_RE = re.compile(r"\bContext\s*<\s*(?:[A-Za-z0-9_':,\s]*,\s*)?([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*>")


def format_attack_path_target(
    instruction: Optional[str],
    accounts_struct: Optional[str],
    vulnerable_field: Optional[str],
) -> str:
    """Format a compact, zero-ambiguity target label (`fn withdraw() -> Withdraw.vault`)."""
    ix = (instruction or "").strip()
    st = (accounts_struct or "").strip()
    fl = (vulnerable_field or "").strip()
    if st and fl:
        rhs = f"{st}.{fl}"
    elif fl:
        rhs = fl
    elif st:
        rhs = st
    else:
        rhs = ""
    if ix and rhs:
        return f"fn {ix}() -> {rhs}"
    if ix:
        return f"fn {ix}()"
    return rhs


def _infer_attack_path_target(
    lines: List[str],
    idx0: int,
    finding: Dict[str, Any],
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Preserve Rust AST attack_path targets or infer (instruction, accounts_struct, vulnerable_field)."""
    existing = finding.get("attack_path") if isinstance(finding.get("attack_path"), dict) else {}
    ix = str(existing.get("instruction") or "").strip() or None
    st = str(existing.get("accounts_struct") or "").strip() or None
    fl = str(existing.get("vulnerable_field") or "").strip() or None

    if not lines or idx0 < 0 or idx0 >= len(lines):
        return ix, st, fl

    # 1. Check enclosing struct (Accounts struct field findings)
    if not st or not fl:
        s_idx, _ = _enclosing_struct_bounds(lines, idx0)
        ms = _STRUCT_NAME_RE.search(lines[s_idx]) if s_idx < len(lines) else None
        if ms and "{" in lines[s_idx]:
            if not st:
                st = ms.group(1)
            if not fl:
                mf = _parse_field_line(lines[idx0])
                if mf:
                    fl = mf["name"]

    # 2. If we have an accounts_struct, map it to its instruction handler
    if st and not ix:
        joined = "\n".join(lines)
        pat = re.compile(
            rf"\bfn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\([^)]*\bContext\s*<[^>]*\b{re.escape(st)}\b[^>]*>",
            re.DOTALL,
        )
        m_ix = pat.search(joined)
        if m_ix:
            ix = m_ix.group(1)

    # 3. Otherwise, infer enclosing fn + Context<Struct> for body-level findings (SOL-003/004/005/006/008/009/012)
    if not ix:
        for k in range(idx0, max(-1, idx0 - 160), -1):
            mf_fn = _FN_NAME_RE.search(lines[k])
            if mf_fn:
                sig_chunk = " ".join(lines[k : min(len(lines), k + 5)])
                if "{" in sig_chunk:
                    ix = mf_fn.group(1)
                    if not st:
                        mc = _CTX_STRUCT_RE.search(sig_chunk)
                        if mc:
                            st = mc.group(1)
                    break

    return ix, st, fl


def build_attack_path(finding: Dict[str, Any], lines: Optional[List[str]] = None) -> Dict[str, Any]:
    """Return structured Attack-Path & Account-Constraint breakdown for UI/CLI/PR rendering."""
    rule_id = str(finding.get("rule_id", "SOL-000")).upper()
    tpl = ATTACK_PATH_TEMPLATES.get(rule_id, {})
    line_no = max(1, int(finding.get("line") or 1))
    idx0 = min(len(lines) - 1, line_no - 1) if lines else -1
    ix, st, fl = _infer_attack_path_target(lines or [], idx0, finding)
    target_label = format_attack_path_target(ix, st, fl)
    if rule_id in {"SOL-002", "SOL-003"} and finding.get("fix"):
        tpl = {**tpl, "mitigation": finding["fix"]}
        constraint = re.search(r"has_one = [\w]+|checked_(?:add|sub|mul|div)", finding["fix"])
        if constraint:
            tpl["missing_constraint"] = constraint.group()
    return {
        "rule_id": rule_id,
        "severity": str(finding.get("severity", "MEDIUM")).upper(),
        "location": f"{finding.get('file', 'lib.rs')}:{line_no}",
        "instruction": ix,
        "accounts_struct": st,
        "vulnerable_field": fl,
        "target_label": target_label,
        "constraint_category": tpl.get("constraint_category", "Anchor Security Invariant"),
        "missing_constraint": tpl.get("missing_constraint", finding.get("fix", "Explicit Anchor validation")),
        "exploit_steps": list(
            tpl.get(
                "exploit_steps",
                [
                    f"Caller triggers instruction referencing `{finding.get('file', 'lib.rs')}:{line_no}`.",
                    f"Missing invariant: {finding.get('root_cause', finding.get('title', rule_id))}.",
                    "Instruction proceeds without enforcing Solana/Anchor security assumptions.",
                ],
            )
        ),
        "state_impact": tpl.get("state_impact", finding.get("root_cause", "Potential unauthorized state transition.")),
        "mitigation": tpl.get("mitigation", finding.get("fix", "Add declarative Anchor constraint.")),
    }


def suggest_patch(source: str, finding: Dict[str, Any]) -> Dict[str, Any]:
    """Generate a deterministic Rust patch suggestion + unified diff + GitHub suggestion block."""
    lines = source.splitlines()
    rule_id = str(finding.get("rule_id", "SOL-000")).upper()
    filename = str(finding.get("file") or "lib.rs")
    line_no = max(1, int(finding.get("line") or 1))
    attack_path = build_attack_path(finding, lines=lines)

    if not lines:
        return {
            "rule_id": rule_id,
            "file": filename,
            "line": line_no,
            "start_line": line_no,
            "end_line": line_no,
            "original_lines": [],
            "patched_lines": [],
            "unified_diff": "",
            "github_suggestion": "",
            "confidence": "low",
            "summary": str(finding.get("fix", "")),
            "attack_path": attack_path,
        }

    idx0 = min(len(lines) - 1, line_no - 1)
    patcher = PATCHERS.get(rule_id)
    if patcher is not None:
        s_idx, e_idx, replacement, confidence, summary = patcher(lines, idx0)
    else:
        s_idx, e_idx, replacement, confidence, summary = _patch_generic(lines, idx0, finding)

    patched_doc = list(lines)
    # Manual findings have no replacement. Do not turn them into deletions.
    if replacement:
        patched_doc[s_idx : e_idx + 1] = replacement

    diff_lines = list(
        difflib.unified_diff(
            lines,
            patched_doc,
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
            n=2,
            lineterm="",
        )
    )
    unified_diff = "\n".join(diff_lines)
    github_suggestion = "```suggestion\n" + "\n".join(replacement) + "\n```" if replacement else ""

    return {
        "rule_id": rule_id,
        "file": filename,
        "line": line_no,
        "start_line": s_idx + 1,
        "end_line": e_idx + 1,
        "original_lines": lines[s_idx : e_idx + 1],
        "patched_lines": replacement,
        "unified_diff": unified_diff,
        "github_suggestion": github_suggestion,
        "confidence": confidence,
        "summary": summary,
        "attack_path": attack_path,
    }


def suggest_patches_for_report(
    report: Dict[str, Any],
    files_map: Optional[Dict[str, str]] = None,
    base_dir: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Generate patch suggestions for all findings in a SolGuard audit report."""
    import os

    cache: Dict[str, str] = dict(files_map or {})
    results: List[Dict[str, Any]] = []
    for finding in report.get("findings", []):
        rel = str(finding.get("file") or report.get("filename") or "lib.rs")
        src = cache.get(rel)
        if src is None and base_dir:
            cand = os.path.join(base_dir, rel)
            if os.path.isfile(cand):
                try:
                    with open(cand, "r", encoding="utf-8", errors="replace") as fh:
                        src = fh.read()
                    cache[rel] = src
                except OSError:
                    src = ""
        if src is None and os.path.isfile(rel):
            try:
                with open(rel, "r", encoding="utf-8", errors="replace") as fh:
                    src = fh.read()
                cache[rel] = src
            except OSError:
                src = ""
        results.append(suggest_patch(src or "", finding))
    return results
