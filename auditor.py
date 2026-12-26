#!/usr/bin/env python3
"""SolGuard — Deterministic Static Security Auditor for Solana Anchor (Rust) Programs."""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Tuple

from rust_ast import _line_starts, parse_source, scan_project_dir, strip_comments_and_strings

SAMPLE_VULNERABLE_VAULT = r"""use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;

declare_id!("SoLGuardVu1nVault11111111111111111111111111");

#[program]
pub mod vulnerable_vault {
    use super::*;

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        // Bug 1 & 2: authority is unchecked AccountInfo, vault lacks has_one
        // Bug 3: raw unchecked arithmetic subtraction can underflow
        vault.balance = vault.balance - amount;
        vault.total_withdrawn = vault.total_withdrawn + amount;

        // Bug 4: arbitrary CPI using untrusted token_program AccountInfo
        let ix = anchor_lang::solana_program::instruction::Instruction {
            program_id: ctx.accounts.token_program.key(),
            accounts: vec![],
            data: amount.to_le_bytes().to_vec(),
        };
        invoke(&ix, &[ctx.accounts.vault.to_account_info(), ctx.accounts.authority.to_account_info()])?;
        Ok(())
    }

    pub fn close_vault(ctx: Context<CloseVault>) -> Result<()> {
        // Bug 6: manual lamport drain without discriminator zeroing enables account revival
        let dest = &ctx.accounts.destination;
        let vault_info = ctx.accounts.vault.to_account_info();
        **dest.lamports.borrow_mut() += vault_info.lamports();
        **vault_info.lamports.borrow_mut() = 0;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
    pub authority: AccountInfo<'info>,
    pub token_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct CloseVault<'info> {
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub destination: UncheckedAccount<'info>,
}

#[account]
pub struct VaultState {
    pub authority: Pubkey,
    pub balance: u64,
    pub total_withdrawn: u64,
    pub bump: u8,
}
"""

SAMPLE_SECURE_VAULT = r"""use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};

declare_id!("SoLGuardSecVault111111111111111111111111111");

#[program]
pub mod secure_vault {
    use super::*;

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.balance = vault
            .balance
            .checked_sub(amount)
            .ok_or(VaultError::InsufficientBalance)?;
        vault.total_withdrawn = vault
            .total_withdrawn
            .checked_add(amount)
            .ok_or(VaultError::MathOverflow)?;

        let seeds = &[b"vault", ctx.accounts.authority.key.as_ref(), &[vault.bump]];
        let signer_seeds = &[&seeds[..]];
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            Transfer {
                from: ctx.accounts.vault_ata.to_account_info(),
                to: ctx.accounts.recipient_ata.to_account_info(),
                authority: ctx.accounts.vault.to_account_info(),
            },
            signer_seeds,
        );
        token::transfer(cpi_ctx, amount)?;
        Ok(())
    }

    pub fn close_vault(_ctx: Context<CloseVault>) -> Result<()> {
        // Safe: Anchor's `close = authority` zeroes data + sets CLOSED_ACCOUNT_DISCRIMINATOR
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(
        mut,
        seeds = [b"vault", authority.key().as_ref()],
        bump = vault.bump,
        has_one = authority,
    )]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub vault_ata: Account<'info, TokenAccount>,
    #[account(mut)]
    pub recipient_ata: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct CloseVault<'info> {
    #[account(
        mut,
        seeds = [b"vault", authority.key().as_ref()],
        bump = vault.bump,
        has_one = authority,
        close = authority,
    )]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[account]
pub struct VaultState {
    pub authority: Pubkey,
    pub balance: u64,
    pub total_withdrawn: u64,
    pub bump: u8,
}

#[error_code]
pub enum VaultError {
    #[msg("Insufficient vault balance")]
    InsufficientBalance,
    #[msg("Arithmetic overflow")]
    MathOverflow,
}
"""

SEV_WEIGHT = {"CRITICAL": 28, "HIGH": 18, "MEDIUM": 10, "LOW": 4}
AUTH_NAME_RE = re.compile(r"(authority|admin|owner|signer|payer)", re.I)


SIGNER_WRAPPER_RE = re.compile(r"^(?:[\w:]+::)?(?:Option|Box)\s*<(.+)>$")
SIGNER_TYPE_RE = re.compile(r"^(?:[\w:]+::)?Signer\s*<[^<>]+>$")


def _flag_name(flag: str) -> str:
    return flag.split("@", 1)[0].strip().lower()


def _is_signer_type(ftype: str) -> bool:
    cur = ftype.strip()
    while True:
        m = SIGNER_WRAPPER_RE.match(cur)
        if not m:
            break
        cur = m.group(1).strip()
    return bool(SIGNER_TYPE_RE.match(cur))


def _is_signer_enforced(attrs: List[Dict[str, Any]], ftype: str) -> bool:
    if _is_signer_type(ftype):
        return True
    return any(_flag_name(f) == "signer" for a in attrs for f in a.get("flags", []))


def _has_constraint(attrs: List[Dict[str, Any]], *keys: str) -> bool:
    wanted = {k.lower() for k in keys}
    for a in attrs:
        if any(_flag_name(f) in wanted for f in a.get("flags", [])):
            return True
        if any(k.strip().lower() in wanted for k in a.get("kv", {}).keys()):
            return True
    return False


def _raw_line(lines: List[str], idx1: int) -> str:
    if 1 <= idx1 <= len(lines):
        return lines[idx1 - 1].strip()
    return ""


ARITH_ASSIGN_RE = re.compile(r"(?<![=!<>])=(?!=)[^;]*(?:\s[\+\-\*]\s|\+\+|--)")
FINANCIAL_VAR_RE = re.compile(r"\b(?:balance|amount|lamports|supply|shares|total_\w+|reward\w*)\b")
CHECKED_ARITH_RE = re.compile(r"\b(?:checked_(?:add|sub|mul|div)|saturating_)\w*\s*\(")
DANGEROUS_T2022_RE = re.compile(r"\b\w*(TransferHook|transfer_hook|PermanentDelegate|permanent_delegate)\w*\b")
T2022_CPI_RE = re.compile(r"\b(mint_to_checked|mint_to|transfer_checked_with_fee|transfer_checked|initialize_mint|set_transfer_hook)\s*\(")
CPI_SIGNER_RE = re.compile(r"\b(CpiContext::new_with_signer|invoke_signed)\s*\(")
SEED_PARAM_RE = re.compile(r"(?:bump|nonce|seed|index|_id$|^id$)", re.I)
VALIDATION_RE = re.compile(r"\b(?:(?:require|assert)(?:_\w+)?!|(?:validate|whitelist|verify)\b)")
SCOPE_RE = re.compile(r"(authority|owner|user|key\(\)|pubkey)", re.I)
CONTEXT_STRUCT_RE = re.compile(r"\bContext\s*<(?:\s*(?:'\w+|'_)\s*,\s*)*(\w+)")


def _extract_context_struct_name(fn: Optional[Dict[str, Any]]) -> Optional[str]:
    if not fn:
        return None
    for p in fn.get("params", []):
        m = CONTEXT_STRUCT_RE.search(p.get("ty", ""))
        if m:
            return m.group(1)
    return None


def _is_typed_program_field(field: Dict[str, Any]) -> bool:
    ty = field.get("ty", "")
    return "Program<" in ty or "Interface<" in ty or _has_constraint(field.get("attrs", []), "address")


def _is_validated_t2022_type(ty: str) -> bool:
    return (
        ("Program<" in ty and "Token2022" in ty)
        or ("Interface<" in ty and "TokenInterface" in ty)
    )


def _is_validated_t2022_field(field: Dict[str, Any]) -> bool:
    ty = field.get("ty", "")
    has_addr = any(
        "spl_token_2022::ID" in a.get("kv", {}).get(k, "")
        for a in field.get("attrs", [])
        for k in ("address", "constraint")
    )
    return _is_validated_t2022_type(ty) or has_addr


_PATH_ROOT_RE = re.compile(
    r"^(?:Some\(\s*)?&?\s*([A-Za-z_]\w*)(?:\.[A-Za-z_]\w*(?:\(\s*\))?)*\s*\)?$"
)


def _strip_anchor_error(expr: str) -> str:
    """Strip trailing Anchor `@ ErrorCode` suffix outside parens/brackets."""
    depth = 0
    for i, ch in enumerate(expr):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "@" and depth == 0:
            return expr[:i].strip()
    return expr.strip()


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        wraps = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i != len(s) - 1:
                    wraps = False
                    break
        if wraps and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _extract_path_root(expr: str) -> Optional[str]:
    s = _strip_outer_parens(expr)
    m = _PATH_ROOT_RE.match(s)
    return m.group(1) if m else None


def _extract_equality_pairs(expr: str) -> List[Tuple[str, str]]:
    """Extract strict equality bindings `(lhs_root, rhs_root)` from an Anchor constraint expression."""
    code = _strip_anchor_error(strip_comments_and_strings(expr))
    if not code or "||" in code:
        return []
    pairs: List[Tuple[str, str]] = []
    for raw_conj in code.split("&&"):
        conj = _strip_outer_parens(raw_conj)
        if not conj or conj.startswith("!") or any(op in conj for op in ("!=", "<=", ">=")):
            continue
        eq_parts = re.split(r"(?<![=!<>])==(?!=)", conj)
        if len(eq_parts) == 2:
            if any(op in eq_parts[0] or op in eq_parts[1] for op in ("<", ">")):
                continue
            r1 = _extract_path_root(eq_parts[0])
            r2 = _extract_path_root(eq_parts[1])
            if r1 and r2 and r1 != r2:
                pairs.append((r1, r2))
            continue
        m_eq = re.match(r"^(.+?)\.eq\(\s*(.+?)\s*\)$", conj)
        if m_eq:
            r1 = _extract_path_root(m_eq.group(1))
            r2 = _extract_path_root(m_eq.group(2))
            if r1 and r2 and r1 != r2:
                pairs.append((r1, r2))
    return pairs


def _is_bound_to_signer_via_sibling(st: Dict[str, Any], target_name: str) -> bool:
    """Return True if sibling constraints bind `target_name` to an enforced Signer via strict equality, has_one, address, or canonical PDA seeds."""
    fields = st.get("fields", [])
    signer_names = {
        f["name"] for f in fields if _is_signer_enforced(f.get("attrs", []), f.get("ty", ""))
    }
    if not signer_names:
        return False
    linked = {target_name}
    changed = True
    while changed:
        changed = False
        for sf in fields:
            sname = sf["name"]
            for a in sf.get("attrs", []):
                kv = a.get("kv", {})
                addr_raw = kv.get("address", "")
                if addr_raw:
                    addr_root = _extract_path_root(_strip_anchor_error(strip_comments_and_strings(addr_raw)))
                    if addr_root:
                        if sname in linked and addr_root in signer_names:
                            return True
                        if sname not in linked and addr_root in linked:
                            linked.add(sname)
                            changed = True
                has_one_raw = kv.get("has_one", "")
                if has_one_raw and not _is_untyped_field(sf):
                    ho_ident = _strip_anchor_error(strip_comments_and_strings(has_one_raw)).strip()
                    if re.fullmatch(r"[A-Za-z_]\w*", ho_ident):
                        if sname in linked and ho_ident in signer_names:
                            return True
                        if sname not in linked and ho_ident in linked:
                            linked.add(sname)
                            changed = True
                cons_raw = kv.get("constraint", "")
                if cons_raw:
                    for r1, r2 in _extract_equality_pairs(cons_raw):
                        if (r1 in linked and r2 in signer_names) or (r2 in linked and r1 in signer_names):
                            return True
                        if sname not in linked and ((r1 == sname and r2 in linked) or (r2 == sname and r1 in linked)):
                            linked.add(sname)
                            changed = True
    for sf in fields:
        if sf["name"] == target_name:
            continue
        if not _has_constraint(sf.get("attrs", []), "bump"):
            continue
        for a in sf.get("attrs", []):
            seeds_raw = a.get("kv", {}).get("seeds", "")
            if not seeds_raw:
                continue
            seeds_code = strip_comments_and_strings(seeds_raw)
            binds_target = any(re.search(rf"\b{re.escape(nm)}\b", seeds_code) for nm in linked)
            binds_signer = any(re.search(rf"\b{re.escape(sn)}\b", seeds_code) for sn in signer_names)
            if binds_target and binds_signer:
                return True
    return False


def _is_pda_lookup_key_only(st: Dict[str, Any], field: Dict[str, Any]) -> bool:
    """Return True strictly from code structure when an immutable account is a canonical PDA seed key alongside a distinct Signer."""
    fname = field["name"]
    attrs = field.get("attrs", [])
    if any(_flag_name(fl) == "mut" for a in attrs for fl in a.get("flags", [])):
        return False
    other_signers = [
        sf["name"]
        for sf in st.get("fields", [])
        if sf["name"] != fname and _is_signer_enforced(sf.get("attrs", []), sf.get("ty", ""))
    ]
    if not other_signers:
        return False
    for sf in st.get("fields", []):
        if sf["name"] == fname:
            continue
        if not _has_constraint(sf.get("attrs", []), "bump"):
            continue
        for a in sf.get("attrs", []):
            seeds_raw = a.get("kv", {}).get("seeds", "")
            if not seeds_raw:
                continue
            seeds_code = strip_comments_and_strings(seeds_raw)
            if re.search(rf"\b{re.escape(fname)}\b", seeds_code):
                return True
    return False


def _is_typed_raw_invoke(
    clean_source: str,
    line_offset: int,
    invoke_match_start: int,
    fn_start_offset: int,
    ctx_fields: Dict[str, Dict[str, Any]],
) -> bool:
    """Return True if raw invoke/invoke_signed executes an SPL/System instruction targeting a typed Program/Interface."""
    invoke_abs = line_offset + invoke_match_start
    call_start = clean_source.find("(", invoke_abs)
    if call_start == -1:
        return False
    call_text = _extract_call_text(clean_source, call_start)
    m_arg = re.match(r"\s*&?\s*(\w+)\b", call_text)
    if not m_arg:
        return False
    ix_var = m_arg.group(1)
    prefix = clean_source[fn_start_offset:invoke_abs]
    defs = list(
        re.finditer(
            rf"\blet\s+(?:mut\s+)?{re.escape(ix_var)}\s*(?::[^=]+)?=\s*([^;]+);",
            prefix,
            re.S,
        )
    )
    if not defs:
        return False
    if re.search(rf"\b{re.escape(ix_var)}\.program_id\s*=", prefix[defs[-1].end():]):
        return False
    rhs = defs[-1].group(1)
    if re.search(r"\bsystem_instruction::\w+\s*\(", rhs):
        return True
    m_spl = re.search(r"\bspl_token(?:_2022)?::instruction::\w+\s*\(", rhs)
    if m_spl:
        builder_args = _extract_call_text(rhs, m_spl.end() - 1)
        first_arg = builder_args.split(",", 1)[0]
        m_pf = re.search(r"\bctx\.accounts\.(\w+)\b", first_arg)
        if m_pf:
            pf = m_pf.group(1)
            if pf in ctx_fields and _is_typed_program_field(ctx_fields[pf]):
                return True
    return False


def _is_untyped_field(field: Dict[str, Any]) -> bool:
    ty = field.get("ty", "")
    return ("AccountInfo" in ty or "UncheckedAccount" in ty) and not _has_constraint(field.get("attrs", []), "address")


def _extract_call_text(source: str, open_idx: int) -> str:
    depth = 0
    for i in range(open_idx, len(source)):
        if source[i] == "(":
            depth += 1
        elif source[i] == ")":
            depth -= 1
            if depth == 0:
                return source[open_idx + 1 : i]
    return source[open_idx + 1 :]


def _enclosing_function(funcs: List[Dict[str, Any]], line: int) -> Optional[Dict[str, Any]]:
    for fn in funcs:
        if fn["start_line"] <= line <= fn["end_line"]:
            return fn
    return None


def _collect_findings_for_source(
    source: str,
    filename: str,
    parsed: Optional[Dict[str, Any]] = None,
    ctx: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    parsed = parsed or parse_source(source, filename)
    ctx = ctx or {}
    seen_seeds: Dict[str, List[Tuple[str, int, str, str, str]]] = ctx.setdefault("seen_seeds", {})
    structs_by_name: Dict[str, Dict[str, Dict[str, Any]]] = ctx.get("structs_by_name", {})
    raw_lines = parsed["lines"]
    clean_lines = parsed["clean_lines"]
    clean_source = parsed["clean"]
    clean_starts = _line_starts(clean_source)
    findings: List[Dict[str, Any]] = []

    # SOL-001/002/004A/007/010 (per-field)
    for st in parsed["accounts_structs"]:
        for f in st["fields"]:
            fname = f["name"]
            ftype = f["ty"]
            attrs = f.get("attrs", [])
            line = f["line"]
            snippet = f.get("raw") or _raw_line(raw_lines, line)

            # SOL-001: Unchecked Signer / Authority Account
            if (
                AUTH_NAME_RE.search(fname)
                and ("AccountInfo" in ftype or "UncheckedAccount" in ftype)
                and not _is_signer_enforced(attrs, ftype)
                and not _is_pda_lookup_key_only(st, f)
            ):
                findings.append({
                    "rule_id": "SOL-001",
                    "severity": "CRITICAL",
                    "title": f"Missing Signer Verification on `{st['name']}.{fname}`",
                    "line": line,
                    "file": filename,
                    "snippet": snippet,
                    "root_cause": f"`{fname}` is declared as `{ftype}` without `Signer<'info>` or `#[account(signer)]`. Any caller can pass an arbitrary public key without signing.",
                    "fix": f"Replace with `pub {fname}: Signer<'info>,` to enforce cryptographic Ed25519 signature validation.",
                })

            # SOL-002: Mutable Account<'info, T> without has_one / seeds / constraint / address / sibling RBAC PDA
            is_mut = any(_flag_name(fl) == "mut" for a in attrs for fl in a.get("flags", []))
            if (
                re.search(r"(?<![A-Za-z])Account<", ftype)
                and is_mut
                and not _has_constraint(attrs, "has_one", "constraint", "seeds", "init", "address")
                and not _is_bound_to_signer_via_sibling(st, fname)
                and not any(t in ftype for t in ("TokenAccount", "Mint", "AssociatedTokenAccount"))
            ):
                findings.append({
                    "rule_id": "SOL-002",
                    "severity": "CRITICAL",
                    "title": f"Missing Ownership / `has_one` Constraint on Mutable `{st['name']}.{fname}`",
                    "line": line,
                    "file": filename,
                    "snippet": snippet,
                    "root_cause": f"Mutable state account `{fname}` (`{ftype}`) has no `has_one`, `seeds`, or `constraint` binding it to an authorized signer, enabling unauthorized state mutation or account substitution.",
                    "fix": f"Add `#[account(mut, seeds = [b\"{fname}\", authority.key().as_ref()], bump = {fname}.bump, has_one = authority)]`.",
                })

            # SOL-004A: Untyped Program Account in Accounts struct
            if any(k in fname.lower() for k in ("program", "dex", "amm", "token_prog")) and ("UncheckedAccount" in ftype or "AccountInfo" in ftype) and not _has_constraint(attrs, "address"):
                findings.append({
                    "rule_id": "SOL-004",
                    "severity": "HIGH",
                    "title": f"Arbitrary CPI Program Spoofing via Untyped `{st['name']}.{fname}`",
                    "line": line,
                    "file": filename,
                    "snippet": snippet,
                    "root_cause": f"`{fname}` uses `{ftype}` instead of typed `Program<'info, Token>` (or `#[account(address = ...)]`). An attacker can supply a malicious program ID during CPI.",
                    "fix": f"Use typed `pub {fname}: Program<'info, Token>,` or constrain `#[account(address = expected_program::ID)]`.",
                })

            # SOL-007: UncheckedAccount missing /// CHECK: safety comment
            if ("UncheckedAccount" in ftype or "AccountInfo" in ftype):
                if "has_check_comment" in f:
                    has_check = bool(f["has_check_comment"])
                else:
                    has_check = False
                    k = f.get("attr_start_line", line) - 2
                    while k >= 0:
                        prev = raw_lines[k].strip()
                        if not prev:
                            k -= 1
                            continue
                        if prev.startswith("///"):
                            if "CHECK:" in prev or "CHECK " in prev:
                                has_check = True
                            k -= 1
                            continue
                        if prev.startswith("#["):
                            k -= 1
                            continue
                        break
                if not has_check:
                    findings.append({
                        "rule_id": "SOL-007",
                        "severity": "MEDIUM",
                        "title": f"Unchecked Account `{st['name']}.{fname}` Missing `/// CHECK:` Safety Invariant",
                        "line": line,
                        "file": filename,
                        "snippet": snippet,
                        "root_cause": f"`{ftype}` bypasses Anchor owner and type validation without documenting or enforcing why the account is safe.",
                        "fix": "Prefer strongly typed `Account<'info, T>`, `Signer<'info>`, or `Program<'info, P>`; otherwise document & verify owner/key invariants.",
                    })

            # SOL-010: PDA seed/bump collision
            for attr in attrs:
                kv = attr.get("kv", {})
                if "seeds" in kv:
                    seeds_raw = kv.get("seeds", "")
                    norm = re.sub(r"\s+", "", seeds_raw)
                    has_bump = _has_constraint(attrs, "bump")
                    if not has_bump:
                        findings.append({
                            "rule_id": "SOL-010",
                            "severity": "HIGH",
                            "title": f"PDA Seed Missing Canonical `bump` Constraint on `{st['name']}.{fname}`",
                            "line": line,
                            "file": filename,
                            "snippet": snippet,
                            "root_cause": f"`seeds = {seeds_raw}` is declared without a `bump` constraint, allowing non-canonical PDA derivation and potential account collision/spoofing.",
                            "fix": f"Add `bump = {fname}.bump` (or `bump`) to the #[account(seeds = ..., bump = ...)] constraint and store the canonical bump.",
                        })
                    # track for collision: same seeds used in different fields without authority-scoping key
                    scope_hint = "scoped" if any(x in norm.lower() for x in ("authority", "owner", "user", "key()", "pubkey")) else "unscoped"
                    seen_seeds.setdefault(norm, []).append((st["name"], line, fname, scope_hint, filename))

    # Body-level rules operate strictly on comment/string-stripped clean lines
    local_structs = parsed["accounts_structs"]
    local_has_anchor_close = any(
        _has_constraint(f.get("attrs", []), "close")
        for st in local_structs
        for f in st["fields"]
    )
    local_validated_t2022 = {
        f["name"]
        for st in local_structs
        for f in st["fields"]
        if _is_validated_t2022_field(f)
    }

    for idx, code in enumerate(clean_lines, 1):
        snippet = _raw_line(raw_lines, idx)
        fn = _enclosing_function(parsed["functions"], idx)
        fn_body = fn["body"] if fn else clean_source
        ctx_struct_name = _extract_context_struct_name(fn)
        ctx_fields = structs_by_name.get(ctx_struct_name, {}) if ctx_struct_name else {}

        # SOL-003: Unchecked arithmetic on financial state variable
        if FINANCIAL_VAR_RE.search(code) and ARITH_ASSIGN_RE.search(code) and not CHECKED_ARITH_RE.search(code):
            findings.append({
                "rule_id": "SOL-003",
                "severity": "HIGH",
                "title": "Unchecked Arithmetic on Financial State Variable",
                "line": idx,
                "file": filename,
                "snippet": snippet,
                "root_cause": "Rust release builds (default in `cargo build-sbf` unless `overflow-checks = true`) wrap integer overflow/underflow silently, allowing balance wrap-around to `u64::MAX`.",
                "fix": "Use `.checked_sub(amount).ok_or(ErrorCode::InsufficientBalance)?` / `.checked_add(...)` AND enable `overflow-checks = true` in `Cargo.toml`.",
            })

        # SOL-005: Non-canonical PDA via create_program_address without find_program_address
        if "create_program_address(" in code and "find_program_address" not in fn_body:
            findings.append({
                "rule_id": "SOL-005",
                "severity": "HIGH",
                "title": "Non-Canonical PDA Derivation (`create_program_address`)",
                "line": idx,
                "file": filename,
                "snippet": snippet,
                "root_cause": "`create_program_address` accepts non-canonical bump seeds (< 255), enabling attackers to derive duplicate PDAs for the same logical user/vault.",
                "fix": "Use Anchor `seeds = [...], bump` constraints or `Pubkey::find_program_address` and store the canonical bump.",
            })

        # SOL-006: Manual lamport zeroing without Anchor `close = ...` or modern assign+realloc closure
        struct_has_close = (
            any(_has_constraint(f.get("attrs", []), "close") for f in ctx_fields.values())
            if ctx_fields
            else local_has_anchor_close
        )
        has_modern_close = bool(
            re.search(r"\.assign\s*\([^)]*system_program", fn_body)
            and re.search(r"\.realloc\s*\(\s*0\b", fn_body)
        )
        if (
            re.search(r"lamports\.borrow_mut\(\)\s*=\s*0", code)
            and "CLOSED_ACCOUNT_DISCRIMINATOR" not in fn_body
            and not has_modern_close
            and not struct_has_close
        ):
            findings.append({
                "rule_id": "SOL-006",
                "severity": "MEDIUM",
                "title": "Unsafe Manual Account Closure (Account Revival Attack)",
                "line": idx,
                "file": filename,
                "snippet": snippet,
                "root_cause": "Zeroing lamports manually without erasing account data and writing `CLOSED_ACCOUNT_DISCRIMINATOR` allows an attacker to refund lamports in the same transaction and revive stale state.",
                "fix": "Use Anchor's declarative `#[account(mut, close = destination)]` constraint instead of manual lamport manipulation.",
            })

        # SOL-004B: Raw invoke() with dynamic instruction program_id (same rule family SOL-004)
        m_inv = re.search(r"\binvoke(?:_signed)?\s*\(", code)
        fn_start_offset = clean_starts[fn["start_line"] - 1] if fn and 1 <= fn["start_line"] <= len(clean_starts) else 0
        if (
            m_inv
            and "CpiContext::new" not in fn_body
            and not _is_typed_raw_invoke(clean_source, clean_starts[idx - 1], m_inv.start(), fn_start_offset, ctx_fields)
        ):
            findings.append({
                "rule_id": "SOL-004",
                "severity": "HIGH",
                "title": "Raw `invoke()` CPI Without Typed `CpiContext` Verification",
                "line": idx,
                "file": filename,
                "snippet": snippet,
                "root_cause": "Raw `solana_program::program::invoke` bypasses Anchor's `Program<'info, T>` program-ID validation, risking arbitrary CPI redirection.",
                "fix": "Use Anchor `CpiContext::new(ctx.accounts.token_program.to_account_info(), ...)` with a typed `Program<'info, T>`.",
            })

        # SOL-008A: Dangerous Token-2022 extensions (TransferHook / PermanentDelegate)
        m_ext = DANGEROUS_T2022_RE.search(code)
        if m_ext:
            context = "\n".join(clean_lines[max(0, idx - 6) : min(len(clean_lines), idx + 5)])
            if not VALIDATION_RE.search(context):
                ext = {"transfer_hook": "TransferHook", "permanent_delegate": "PermanentDelegate"}.get(m_ext.group(1), m_ext.group(1))
                findings.append({
                    "rule_id": "SOL-008",
                    "severity": "HIGH",
                    "title": f"Unvalidated Token-2022 `{ext}` Extension Authority",
                    "line": idx,
                    "file": filename,
                    "snippet": snippet,
                    "root_cause": f"Token-2022 `{ext}` grants its configured authority power to block transfers or seize/redelegate tokens from any holder; no validation or whitelist of that authority is enforced.",
                    "fix": "Constrain the extension authority with `#[account(address = trusted_authority::ID)]` and validate config via `require!`/`assert!` before enabling the extension.",
                })

        # SOL-008B: Token-2022 CPI with unvalidated token program (struct-scoped + helper param types)
        m_cpi = T2022_CPI_RE.search(code)
        if m_cpi:
            fn_has_t2022_param = any(
                _is_validated_t2022_type(p.get("ty", ""))
                for p in (fn.get("params", []) if fn else [])
            )
            if ctx_fields:
                has_t2022_prog = fn_has_t2022_param or any(_is_validated_t2022_field(f) for f in ctx_fields.values())
                has_legacy_token = any("Program<" in f["ty"] and "Token" in f["ty"] for f in ctx_fields.values())
                has_untyped_token = any(
                    _is_untyped_field(f) and "token" in fn_k.lower()
                    for fn_k, f in ctx_fields.items()
                )
            else:
                has_t2022_prog = fn_has_t2022_param or bool(local_validated_t2022)
                has_legacy_token = any(
                    "Program<" in f["ty"] and "Token" in f["ty"]
                    for st in local_structs
                    for f in st["fields"]
                )
                has_untyped_token = any(
                    _is_untyped_field(f) and "token" in f["name"].lower()
                    for st in local_structs
                    for f in st["fields"]
                )
            is_t2022_context = bool(re.search(r"(token_2022|Token2022|token_interface|transfer_hook)", code + "\n" + fn_body))
            if not has_t2022_prog and (is_t2022_context or has_untyped_token or not has_legacy_token):
                findings.append({
                    "rule_id": "SOL-008",
                    "severity": "HIGH",
                    "title": f"Token-2022 `{m_cpi.group(1)}` CPI With Unvalidated Token Program",
                    "line": idx,
                    "file": filename,
                    "snippet": snippet,
                    "root_cause": f"`{m_cpi.group(1)}` is invoked without a typed `Program<'info, Token2022>` or `Interface<'info, TokenInterface>` / `#[account(address = spl_token_2022::ID)]` constraint; an attacker can substitute a spoofed token program.",
                    "fix": "Declare `pub token_program: Program<'info, Token2022>,` (or `Interface<'info, TokenInterface>`) and pass its `to_account_info()` into `CpiContext::new`.",
                })

        # SOL-009: CPI Signer Propagation via CpiContext::new_with_signer / invoke_signed
        m_signer = CPI_SIGNER_RE.search(code)
        if m_signer:
            line_offset = clean_starts[idx - 1]
            call_start = clean_source.find("(", line_offset + m_signer.start())
            call_text = _extract_call_text(clean_source, call_start) if call_start != -1 else ""
            fn_params = fn.get("params", []) if fn else []
            has_canonical_find_pda = "find_program_address" in fn_body
            user_seed_params = [
                p["name"]
                for p in fn_params
                if SEED_PARAM_RE.search(p["name"])
                and not (
                    not ctx_struct_name
                    and has_canonical_find_pda
                    and p.get("ty", "").lstrip().startswith("&")
                )
            ]
            program_fields = re.findall(r"ctx\.accounts\.(\w+)", call_text[:160])
            untyped_target: List[str] = []
            for pf in program_fields:
                if ctx_fields and pf in ctx_fields:
                    if _is_untyped_field(ctx_fields[pf]):
                        untyped_target.append(pf)
                elif not ctx_fields:
                    # fallback when function has no resolved Context<Struct>
                    matched = [
                        f for st in local_structs for f in st["fields"] if f["name"] == pf
                    ]
                    if matched and all(_is_untyped_field(f) for f in matched):
                        untyped_target.append(pf)
                    elif not matched and pf in ("token_program", "token2022_program", "transfer_hook_program"):
                        untyped_target.append(pf)
            if not ctx_fields and not untyped_target and m_signer.group(1) == "CpiContext::new_with_signer":
                first_cpi_arg = call_text.split(",", 1)[0]
                m_hp = re.search(r"\b(\w+)\b", first_cpi_arg)
                if m_hp:
                    hp_name = m_hp.group(1)
                    for p in fn_params:
                        if p["name"] == hp_name and ("AccountInfo" in p.get("ty", "") or "UncheckedAccount" in p.get("ty", "")):
                            untyped_target.append(hp_name)
                            break
            seed_block = call_text + "\n" + "\n".join(
                l for l in fn_body.splitlines() if "seed" in l.lower() or "bump" in l.lower() or "nonce" in l.lower()
            )
            user_controlled_seeds = [p for p in user_seed_params if re.search(rf"\b{re.escape(p)}\b", seed_block)]
            missing_canonical_bump = (
                "ctx.accounts." in seed_block
                and not re.search(r"\b(?:[A-Za-z0-9_]*_)?bump(?:_[A-Za-z0-9_]*)?\b", seed_block, re.I)
            )
            if untyped_target or user_controlled_seeds or missing_canonical_bump:
                reasons = []
                if untyped_target:
                    reasons.append(f"unchecked target program account `{untyped_target[0]}`")
                if user_controlled_seeds:
                    reasons.append(f"user-controlled signer seed parameter `{user_controlled_seeds[0]}`")
                if missing_canonical_bump and not user_controlled_seeds:
                    reasons.append("PDA signer seeds without a canonical `bump` constraint")
                findings.append({
                    "rule_id": "SOL-009",
                    "severity": "HIGH",
                    "title": "Unsafe CPI Signer Propagation",
                    "line": idx,
                    "file": filename,
                    "snippet": snippet,
                    "root_cause": "`" + m_signer.group(1) + "` uses " + " and ".join(reasons) + ", enabling CPI authority spoofing or arbitrary PDA signer derivation.",
                    "fix": "Use a typed `Program<'info, T>` target and canonical PDA seeds bound by `#[account(seeds = [...], bump = account.bump)]`, never caller-supplied bump/seed parameters.",
                })

    return findings


def _seed_collision_findings(
    seen_seeds: Dict[str, List[Tuple[str, int, str, str, str]]],
    lines_by_file: Dict[str, List[str]],
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for norm, uses in seen_seeds.items():
        if len(uses) < 2:
            continue
        names = {(u[0], u[2]) for u in uses}
        unscoped = [u for u in uses if u[3] == "unscoped"]
        if len(names) > 1 and unscoped:
            u = uses[0]
            findings.append({
                "rule_id": "SOL-010",
                "severity": "HIGH",
                "title": "PDA Seed Collision Risk (Duplicate/Unscoped Seeds)",
                "line": u[1],
                "file": u[4],
                "snippet": _raw_line(lines_by_file.get(u[4], []), u[1]),
                "root_cause": f"Identical PDA seeds `{norm}` are reused across multiple accounts ({', '.join(sorted({x[0]+'.'+x[2] for x in uses}))}) without an owner/authority discriminator, risking account collision.",
                "fix": "Include a unique namespace and authority key in seeds (e.g. `[b\"vault\", authority.key().as_ref()]`) and enforce `bump` per account.",
            })
    return findings


def _normalize_files(files_or_dir: Any) -> Dict[str, str]:
    if isinstance(files_or_dir, (str, os.PathLike)):
        return scan_project_dir(os.fspath(files_or_dir))
    files: Dict[str, str] = {}
    if isinstance(files_or_dir, dict):
        for k, v in files_or_dir.items():
            files[str(k)] = str(v)
        return files
    if isinstance(files_or_dir, (list, tuple)):
        for item in files_or_dir:
            if isinstance(item, dict):
                name = str(item.get("filename") or item.get("path") or item.get("name") or "lib.rs")
                files[name] = str(item.get("source") if item.get("source") is not None else item.get("content", ""))
            elif isinstance(item, (tuple, list)) and len(item) >= 2:
                files[str(item[0])] = str(item[1])
            elif isinstance(item, (str, os.PathLike)):
                for rel, src in scan_project_dir(os.fspath(item)).items():
                    files[rel] = src
    return files


def _finalize(findings: List[Dict[str, Any]], files: Dict[str, str], lines_scanned: int, primary_name: str) -> Dict[str, Any]:
    seen = set()
    uniq: List[Dict[str, Any]] = []
    for f in findings:
        k = (f["rule_id"], f["line"], f.get("file", primary_name), f.get("title",""))
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    penalty = sum(SEV_WEIGHT.get(f["severity"], 5) for f in uniq)
    score = max(0, 100 - penalty)
    counts = {sev: sum(1 for f in uniq if f["severity"] == sev) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    grade = "A+" if score >= 95 else ("A" if score >= 85 else ("B" if score >= 70 else ("C" if score >= 50 else "F")))
    return {
        "filename": primary_name,
        "files_scanned": list(files.keys()),
        "lines_scanned": lines_scanned,
        "security_score": score,
        "grade": grade,
        "counts": counts,
        "total_findings": len(uniq),
        "findings": uniq,
    }


def audit_anchor_project(files_or_dir: Any) -> Dict[str, Any]:
    files = _normalize_files(files_or_dir)
    if not files:
        return _finalize([], {}, 0, "<empty>")

    ctx: Dict[str, Any] = {
        "seen_seeds": {},
        "structs_by_name": {},
    }
    parsed_map: Dict[str, Dict[str, Any]] = {}
    lines_by_file: Dict[str, List[str]] = {}
    total_lines = 0

    for filename, source in files.items():
        parsed = parse_source(source, filename)
        parsed_map[filename] = parsed
        lines_by_file[filename] = parsed["lines"]
        total_lines += len(parsed["lines"])
        for st in parsed["accounts_structs"]:
            ctx["structs_by_name"][st["name"]] = {f["name"]: f for f in st["fields"]}

    findings: List[Dict[str, Any]] = []
    for filename, source in files.items():
        findings.extend(_collect_findings_for_source(source, filename, parsed=parsed_map[filename], ctx=ctx))
    findings.extend(_seed_collision_findings(ctx["seen_seeds"], lines_by_file))
    return _finalize(findings, files, total_lines, next(iter(files)))


def audit_anchor_source(source: str, filename: str = "lib.rs") -> Dict[str, Any]:
    return audit_anchor_project({filename: source})
