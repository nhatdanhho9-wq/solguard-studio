#!/usr/bin/env python3
"""SolGuard — Deterministic Static Security Auditor for Solana Anchor (Rust) Programs."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import tomllib
from typing import Any, Dict, List, Optional, Tuple

from rust_ast import _line_starts, collect_project_sources, parse_source, strip_comments_and_strings

SAMPLE_VULNERABLE_VAULT = r"""use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;

declare_id!("SoLGuardVu1nVau1t11111111111111111111111111");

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


def _close_target_names(st: Dict[str, Any]) -> set:
    """Account names referenced by a sibling `close = <name>` constraint."""
    names = set()
    for field in st.get("fields", []):
        for attr in field.get("attrs", []):
            raw = (attr.get("kv") or {}).get("close", "")
            if not raw:
                continue
            tok = re.match(r"([A-Za-z_]\w*)", raw.strip())
            if tok:
                names.add(tok.group(1))
    return names


def _bracket_window(text: str, idx: int) -> str:
    start = text.rfind("[", 0, idx)
    if start < 0:
        return text
    depth = 0
    for i in range(start, len(text)):
        ch = text[i]
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return text[start:]


def _has_shared_mint_pda_signer(fn_body: str) -> bool:
    """True when CPI signer seeds are scoped only by a shared mint."""
    if "with_signer" not in fn_body and "invoke_signed" not in fn_body:
        return False
    for match in SHARED_MINT_SEED_RE.finditer(fn_body):
        window = _bracket_window(fn_body, match.start())
        if not UNIQUE_PDA_SEED_RE.search(window):
            return True
    return False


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


# Compound `+=`/`-=`/`*=`/`/=` (no spaces) and `x = x + y` both count.
# `(?<![=!<>])` keeps `==`, `!=`, `<=`, `>=` from looking like assignment.
ARITH_ASSIGN_RE = re.compile(
    r"(?:(?<![=!<>])=(?!=)[^;]*?\s(?P<binary>[+*/-])\s|(?<![=!<>])(?P<compound>[+*/-])=(?!=))"
)
FINANCIAL_VAR_RE = re.compile(r"\b(?:balance|amount|lamports|supply|shares|total_\w+|reward\w*)\b")
CHECKED_ARITH_RE = re.compile(r"\b(?:checked_(?:add|sub|mul|div)|saturating_)\w*\s*\(")
# Mint-only PDA signer seeds (coral 8-pda-sharing): `.mint.as_ref()` inside the
# seed list, with no unique authority/destination key in that same list.
SHARED_MINT_SEED_RE = re.compile(r"\.\s*(?:mint|token_mint|collection_mint)\s*\.\s*as_ref\s*\(")
UNIQUE_PDA_SEED_RE = re.compile(
    r"\.\s*(?:authority|owner|user|payer|wallet|destination|withdraw_destination)\b"
    r"|\b(?:authority|owner|user|payer|withdraw_destination)\s*\.\s*key\s*\("
)
# Anchor `close` that writes CLOSED_ACCOUNT_DISCRIMINATOR but never checks it
# on a later lamport move is still revivable (sealevel insecure-still-still).
# The secure twin adds `discriminator != CLOSED_ACCOUNT_DISCRIMINATOR`.
FORCE_DEFUND_GUARD_RE = re.compile(
    r"(?:!=\s*(?:anchor_lang::__private::)?CLOSED_ACCOUNT_DISCRIMINATOR"
    r"|CLOSED_ACCOUNT_DISCRIMINATOR\s*!=)"
)
DANGEROUS_T2022_RE = re.compile(r"\b\w*(TransferHook|transfer_hook|PermanentDelegate|permanent_delegate)\w*\b")
# `ErrorCode::NoExtraAccountsForTransferHook` and `err!(...)` are not extension setup.
_ERROR_PATH_RE = re.compile(
    r"\b[A-Za-z_][A-Za-z0-9_]*Error(?:Code)?\s*::\s*[A-Za-z0-9_]+"
    r"|\bErrorCode\s*::\s*[A-Za-z0-9_]+"
    r"|\berr!\s*\([^)]*\)"
    r"|\berror!\s*\([^)]*\)"
)
T2022_CPI_RE = re.compile(r"\b(mint_to_checked|mint_to|transfer_checked_with_fee|transfer_checked|initialize_mint|set_transfer_hook)\s*\(")
CPI_SIGNER_RE = re.compile(r"\b(CpiContext::new_with_signer|invoke_signed)\s*\(")
SEED_PARAM_RE = re.compile(r"(?:bump|nonce|seed|index|_id$|^id$)", re.I)
VALIDATION_RE = re.compile(r"\b(?:(?:require|assert)(?:_\w+)?!|(?:validate|whitelist|verify)\b)")
SCOPE_RE = re.compile(r"(authority|owner|user|key\(\)|pubkey)", re.I)
CONTEXT_STRUCT_RE = re.compile(r"\bContext\s*<(?:\s*(?:'\w+|'_)\s*,\s*)*(\w+)")


def _enum_interior_lines(clean_lines: List[str]) -> set:
    """1-based lines that sit inside an `enum` body, including `#[error_code]` enums."""
    inside: set = set()
    pending_enum = False
    stack: List[str] = []
    for idx, line in enumerate(clean_lines, 1):
        if re.search(r"\benum\b", line):
            pending_enum = True
        opened_enum = False
        for ch in line:
            if ch == "{":
                kind = "other"
                if pending_enum:
                    kind = "enum"
                    pending_enum = False
                    opened_enum = True
                elif stack:
                    kind = stack[-1]
                stack.append(kind)
            elif ch == "}" and stack:
                stack.pop()
        if opened_enum or (stack and "enum" in stack):
            inside.add(idx)
    return inside


def _t2022_extension_mention_is_operational(code: str) -> bool:
    """True when a TransferHook/PermanentDelegate token configures or reads the extension.

    Error-enum variants (`NoExtraAccountsForTransferHook`) and `ErrorCode::` returns
    are names, not Token-2022 authority changes. Orca `errors.rs` was 196 of these.
    """
    stripped = _ERROR_PATH_RE.sub(" ", code)
    if not DANGEROUS_T2022_RE.search(stripped):
        return False
    if re.match(r"^\s*(?:pub\s+)?[A-Z][A-Za-z0-9_]*\s*(?:,|=|;)\s*$", stripped.strip()):
        return False
    return True


_SYSVAR_KIND = {
    "rent": "rent",
    "rent_sysvar": "rent",
    "sysvar_rent": "rent",
    "clock": "clock",
    "clock_sysvar": "clock",
    "sysvar_clock": "clock",
    "slot_hashes": "slot_hashes",
    "slot_hashes_sysvar": "slot_hashes",
    "instructions": "instructions",
    "instructions_sysvar": "instructions",
    "ix_sysvar": "instructions",
    "sysvar_instructions": "instructions",
    "stake_history": "stake_history",
    "epoch_schedule": "epoch_schedule",
}
_SYSVAR_RUST_TYPE = {
    "rent": "Rent",
    "clock": "Clock",
    "slot_hashes": "SlotHashes",
    "instructions": "Instructions",
    "stake_history": "StakeHistory",
    "epoch_schedule": "EpochSchedule",
}
_TOKEN_ACCOUNT_INNERS = {"TokenAccount", "Mint", "AssociatedTokenAccount"}


def _account_inner_type(ftype: str) -> Optional[str]:
    """Return the inner `T` of `Account<'info, T>`, skipping SPL token accounts."""
    match = re.search(r"\bAccount\s*<\s*'info\s*,\s*([^>]+)>", ftype)
    if not match:
        return None
    base = match.group(1).strip().split("::")[-1].strip()
    if base in _TOKEN_ACCOUNT_INNERS:
        return None
    return base


def _funcs_for_struct(parsed: Dict[str, Any], struct_name: str) -> List[Dict[str, Any]]:
    return [
        fn for fn in (parsed.get("functions") or [])
        if _extract_context_struct_name(fn) == struct_name
    ]


def _is_raw_untyped_account(ftype: str) -> bool:
    return "AccountInfo" in ftype or "UncheckedAccount" in ftype


def _field_is_mutated(fname: str, field: Dict[str, Any], fn_blob: str) -> bool:
    attrs = field.get("attrs", [])
    if any(_flag_name(fl) == "mut" for a in attrs for fl in a.get("flags", [])):
        return True
    if re.search(rf"&\s*mut\s+ctx\.accounts\.{re.escape(fname)}\b", fn_blob):
        return True
    return False


def _seeds_norm(field: Dict[str, Any]) -> Optional[str]:
    for attr in field.get("attrs", []):
        seeds = attr.get("kv", {}).get("seeds")
        if seeds:
            return re.sub(r"\s+", "", seeds)
    return None


def _alias_pair_guarded(name_a: str, name_b: str, struct_blob: str, fn_blob: str) -> bool:
    """True when a constraint or handler rejects passing the same account as both fields."""
    blob = struct_blob + "\n" + fn_blob
    a, b = re.escape(name_a), re.escape(name_b)
    if re.search(rf"\b{a}\b[\s\S]{{0,120}}!=[\s\S]{{0,120}}\b{b}\b", blob):
        return True
    if re.search(rf"\b{b}\b[\s\S]{{0,120}}!=[\s\S]{{0,120}}\b{a}\b", blob):
        return True
    if re.search(rf"require_keys_neq!\s*\([^)]*\b{a}\b[^)]*\b{b}\b", blob):
        return True
    if re.search(rf"require_keys_neq!\s*\([^)]*\b{b}\b[^)]*\b{a}\b", blob):
        return True
    eq = re.search(
        rf"\b(?:ctx\.accounts\.)?{a}\b[\s\S]{{0,60}}\.key\(\)[\s\S]{{0,40}}==[\s\S]{{0,60}}\b(?:ctx\.accounts\.)?{b}\b",
        fn_blob,
    )
    if eq:
        window = fn_blob[eq.start(): eq.start() + 500]
        if "return Err" in window or "err!" in window or "Err(" in window:
            return True
    return False


def _sysvar_checked_in_body(kind: str, fn_blob: str) -> bool:
    rust_ty = _SYSVAR_RUST_TYPE[kind]
    if f"sysvar::{kind}" in fn_blob:
        return True
    if re.search(rf"\b{rust_ty}::(?:id|ID)\b", fn_blob):
        return True
    if "check_id" in fn_blob and kind.replace("_", "") in fn_blob.lower().replace("_", ""):
        return True
    return False


def _manual_account_proofs(fname: str, fn_blob: str) -> set:
    """Imperative proofs on one account field.

    A program-owner compare alone is not enough: type-cosplay `insecure` checks
    `accounts.user.owner` and is still vulnerable without a discriminant guard.
    """
    if not fname or not fn_blob:
        return set()
    f = re.escape(fname)
    acct = rf"accounts\.{f}\b"
    proofs = set()
    if re.search(rf"{acct}\.is_signer\b", fn_blob):
        proofs.add("signer")
    if re.search(rf"{acct}\.owner\b", fn_blob):
        proofs.add("program_owner")
    key = rf"accounts\.{f}\.key(?:\(\))?"
    path = r"(?:[A-Za-z_][\w]*\.)*"
    id_token = r"(?:sysvar::[A-Za-z0-9_:]+|[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*::ID)"
    if (
        re.search(rf"{path}{key}\s*(?:!=|==)\s*&?\s*{id_token}", fn_blob)
        or re.search(rf"&?\s*{id_token}\s*(?:!=|==)\s*{path}{key}", fn_blob)
        or re.search(rf"require(?:_eq|_keys_eq)!\s*\([^)]*{key}\s*,\s*{id_token}", fn_blob)
        or re.search(rf"require(?:_eq|_keys_eq)!\s*\([^)]*{id_token}\s*,\s*{path}{key}", fn_blob)
    ):
        proofs.add("address")
    if re.search(rf"{acct}\.lamports\.borrow_mut\(\)", fn_blob):
        proofs.add("lamport_sink")
    if "program_owner" in proofs and re.search(rf"unpack\s*\(\s*&[^)]*{acct}", fn_blob):
        proofs.add("spl_owner")
    if (
        "CLOSED_ACCOUNT_DISCRIMINATOR" in fn_blob
        and re.search(r"discriminator\s*!=", fn_blob)
        and re.search(rf"(?:let\s+\w+\s*=\s*&?\s*ctx\.{acct}|&ctx\.{acct})[\s\S]{{0,500}}try_borrow_data", fn_blob)
    ):
        proofs.add("closed_guard")
    return proofs


def _sol001_proven(proofs: set) -> bool:
    # `cpi_authority` is the signer pubkey of a pinned SPL instruction. The token
    # program rejects the CPI unless that account signed. It is not a free pass
    # for every field named authority.
    return bool(proofs & {"signer", "cpi_authority"})


def _sol007_proven(proofs: set) -> bool:
    return bool(proofs & {"signer", "address", "lamport_sink", "borsh_guard", "spl_owner", "closed_guard", "cpi_peer"})


_SPL_AUTHORITY_ARG_INDEX = {
    "transfer": 3,
    "mint_to": 3,
    "mint_to_checked": 3,
    "burn": 3,
    "burn_checked": 3,
    "approve": 3,
    "transfer_checked": 4,
    "approve_checked": 4,
}


def _split_top_level_commas(text: str) -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    depth = 0
    for ch in text:
        if ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _rewrites_program_id(blob: str) -> bool:
    return bool(re.search(r"\.program_id\s*=", blob))


def _account_trusts_raw_bytes(fname: str, fn_blob: str) -> bool:
    """True when the handler reads or writes the account instead of only passing it into CPI."""
    acct = rf"accounts\.{re.escape(fname)}\b"
    if re.search(rf"{acct}\.(?:data|lamports)\.borrow", fn_blob):
        return True
    if re.search(rf"{acct}\.(?:try_borrow_mut_data|try_borrow_data|assign|realloc)\b", fn_blob):
        return True
    return False


def _program_arg_pinned(arg: str, prefix: str, ctx_fields: Optional[Dict[str, Dict[str, Any]]] = None) -> bool:
    """True when an instruction's program-id argument is a constant ID or a checked account."""
    if re.search(r"\b(?:spl_token(?:::ID|_2022::ID)|system_program::ID)\b", arg):
        return True
    m = re.search(r"ctx\.accounts\.(\w+)", arg)
    if not m:
        return False
    field = m.group(1)
    if "address" in _manual_account_proofs(field, prefix):
        return True
    if ctx_fields and field in ctx_fields and _is_typed_program_field(ctx_fields[field]):
        return True
    return False


def _pinned_validating_cpi(fn_blob: str, ctx_fields: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, set]:
    """Accounts that are only metas of a pinned SPL instruction the callee validates.

    A later `ix.program_id = ...` drops the pin. An account whose data or lamports
    are read in the handler stays unproven: the token program does not cover that read.
    """
    peers: set = set()
    authorities: set = set()
    if not fn_blob or _rewrites_program_id(fn_blob):
        return {"peers": peers, "authorities": authorities}
    for m in re.finditer(
        r"\bspl_token(?:_2022)?::instruction::(transfer_checked|transfer|mint_to_checked|mint_to|burn_checked|burn|approve_checked|approve)\s*\(",
        fn_blob,
    ):
        name = m.group(1)
        auth_idx = _SPL_AUTHORITY_ARG_INDEX.get(name)
        if auth_idx is None:
            continue
        inner = _extract_call_text(fn_blob, m.end() - 1)
        args = _split_top_level_commas(inner)
        if not args or not _program_arg_pinned(args[0], fn_blob[: m.start()], ctx_fields):
            continue
        for i, arg in enumerate(args):
            if i == 0:
                continue
            fm = re.search(r"ctx\.accounts\.(\w+)", arg)
            if not fm:
                continue
            field = fm.group(1)
            if _account_trusts_raw_bytes(field, fn_blob):
                continue
            peers.add(field)
            if i == auth_idx:
                authorities.add(field)
    return {"peers": peers, "authorities": authorities}


def _inline_pinned_invoke(call_text: str, fn_body: str, ctx_fields: Optional[Dict[str, Dict[str, Any]]] = None) -> bool:
    """Raw invoke whose instruction program id is pinned before the call."""
    if _rewrites_program_id(fn_body):
        return False
    if re.search(r"\bsystem_instruction::\w+\s*\(", call_text):
        return True
    m = re.search(r"\bspl_token(?:_2022)?::instruction::(\w+)\s*\(", call_text)
    if not m:
        return False
    inner = _extract_call_text(call_text, m.end() - 1)
    args = _split_top_level_commas(inner)
    if not args:
        return False
    marker = m.group(0)
    pos = fn_body.find(marker)
    prefix = fn_body[:pos] if pos != -1 else fn_body
    return _program_arg_pinned(args[0], prefix, ctx_fields)


# Both front ends normalize an account-bound condition to "$" and consult
# this same polarity table. The standalone CLI needs no compiled scanner.
_INIT_GUARD = json.loads((Path(__file__).resolve().parent / "rust_engine/src/init_guard.json").read_text())
_READONLY_GUARD_METHODS = frozenset({"key", "as_ref", "to_bytes", "len", "is_empty", "clone", "copied"})


def _find_balanced_close(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for i in range(open_idx, len(text)):
        ch = text[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def _compact_guard_expr(expr: str) -> str:
    return re.sub(r"\s+", "", _strip_outer_parens(expr))


def _is_pure_readonly_let_rhs(rhs: str) -> bool:
    if not rhs or any(bad in rhs for bad in ("=", "{", "}", "&mut", "borrow_mut", "serialize")):
        return False
    if re.fullmatch(r"(?:\d+[A-Za-z0-9_]*|true|false)", rhs):
        return True
    if not re.fullmatch(r"[&*!]?[A-Za-z_][\w:]*(?:\.[A-Za-z_]\w*(?:\(\))?)*", rhs):
        return False
    for method in re.findall(r"\.([A-Za-z_]\w*)\(\)", rhs):
        if method not in _READONLY_GUARD_METHODS:
            return False
    return True


def _discriminant_guarded_field(
    kind: str, condition: str, manual_aliases: Dict[str, str]
) -> Optional[str]:
    if "&&" in condition or "||" in condition:
        return None
    sep = {"reject_if": "!=", "require": "==", "require_eq": ","}.get(kind)
    if not sep or sep not in condition:
        return None
    lhs, rhs = condition.split(sep, 1)
    if not lhs or not rhs or lhs == rhs or lhs in ("true", "false") or rhs in ("true", "false"):
        return None
    for side in (lhs, rhs):
        if "." in side:
            base, member = side.rsplit(".", 1)
            if member in ("discriminant", "discriminator") and base in manual_aliases:
                return manual_aliases[base]
    return None


def _analyze_init_guards(fn_blob: str) -> Tuple[set, set, set]:
    """Accept unconditional, pre-write rejection of an initialized or mismatched target."""
    init_if_needed: set = set()
    manual_init: set = set()
    manual_discriminant: set = set()
    init_aliases: Dict[str, str] = {}
    manual_aliases: Dict[str, str] = {}
    rest = fn_blob.strip()
    while rest:
        m_let = re.match(r"^let\s+(?:mut\s+)?(\w+)\s*(?::[^=;{}]+)?=\s*([^;{}]+);", rest)
        if m_let:
            name, raw_rhs = m_let.groups()
            if name in ("ctx", "_"):
                break
            rhs = re.sub(r"\s+", "", raw_rhs)
            init_aliases.pop(name, None)
            manual_aliases.pop(name, None)
            m_manual = re.fullmatch(
                r"[\w:]+::try_from_slice\(&ctx\.accounts\.(\w+)\.(?:data\.borrow\(\)|try_borrow_data\(\)\?)\)(?:\?|\.unwrap\(\))?",
                rhs,
            )
            m_init = re.fullmatch(r"(?:&mut|&)?ctx\.accounts\.(\w+)", rhs)
            if m_manual:
                manual_aliases[name] = m_manual.group(1)
            elif m_init:
                init_aliases[name] = m_init.group(1)
            elif not _is_pure_readonly_let_rhs(rhs):
                break
            rest = rest[m_let.end():].lstrip()
            continue

        kind = ""
        condition = ""
        m_if = re.match(r"^if(?:\s+|(?=[(!]))", rest)
        m_mac = re.match(r"^(require(?:_eq|_neq)?)\s*!\s*\(", rest)
        if m_if:
            brace = rest.find("{")
            semi = rest.find(";")
            if brace == -1 or (semi != -1 and semi < brace):
                break
            close_brace = _find_balanced_close(rest, brace, "{", "}")
            if close_brace == -1:
                break
            after_if = rest[close_brace + 1:].lstrip()
            if re.match(r"^else\b", after_if):
                break
            inner = rest[brace + 1:close_brace].strip()
            if inner.endswith(";"):
                inner = inner[:-1].strip()
            m_ret = re.match(r"^return\s+(?:Err|err\s*!)\s*\(", inner)
            if not m_ret:
                break
            close_ret = _find_balanced_close(inner, m_ret.end() - 1, "(", ")")
            if close_ret != len(inner) - 1:
                break
            kind = "reject_if"
            condition = _compact_guard_expr(rest[2:brace])
            rest = after_if
        elif m_mac:
            close_mac = _find_balanced_close(rest, m_mac.end() - 1, "(", ")")
            if close_mac == -1:
                break
            tail = rest[close_mac + 1:].lstrip()
            if not tail.startswith(";"):
                break
            kind = m_mac.group(1)
            args = _split_top_level_commas(rest[m_mac.end():close_mac])
            count = 1 if kind == "require" else 2
            if len(args) < count + 1:
                break
            condition = ",".join(_compact_guard_expr(a) for a in args[:count])
            rest = tail[1:].lstrip()
        else:
            break

        disc_field = _discriminant_guarded_field(kind, condition, manual_aliases)
        if disc_field:
            manual_discriminant.add(disc_field)

        for form in _INIT_GUARD[kind]:
            prefix, suffix = form.split("$", 1)
            if not (condition.startswith(prefix) and condition.endswith(suffix)):
                continue
            end_pos = len(condition) - len(suffix) if suffix else len(condition)
            path = condition[len(prefix):end_pos]
            if "." not in path:
                continue
            base, flag = path.rsplit(".", 1)
            if flag not in _INIT_GUARD["flags"]:
                continue
            if base in manual_aliases:
                manual_init.add(manual_aliases[base])
            elif base in init_aliases:
                init_if_needed.add(init_aliases[base])
            elif base.startswith("ctx.accounts."):
                field = base[len("ctx.accounts."):]
                if re.fullmatch(r"\w+", field):
                    init_if_needed.add(field)
    return init_if_needed, manual_init, manual_discriminant


def _has_init_guard(fn_blob: str, account: str, *, manual: bool = False) -> bool:
    """Accept unconditional, pre-write rejection of an initialized target."""
    init_set, manual_set, _ = _analyze_init_guards(fn_blob)
    return account in (manual_set if manual else init_set)


def _has_borsh_guard(fn_blob: str, account: str) -> bool:
    _, manual_set, disc_set = _analyze_init_guards(fn_blob)
    return account in manual_set or account in disc_set


def _manual_rewrite_accounts(fn_blob: str) -> List[str]:
    """Accounts both Borsh-deserialized and written back in the same handler."""
    if "try_from_slice" not in fn_blob or "serialize" not in fn_blob:
        return []
    names = set(re.findall(r"ctx\.accounts\.(\w+)", fn_blob))
    rewritten: List[str] = []
    for name in sorted(names):
        deser = re.search(
            rf"try_from_slice\s*\([^;]{{0,200}}ctx\.accounts\.{re.escape(name)}\b"
            rf"|ctx\.accounts\.{re.escape(name)}\b[^;]{{0,160}}try_from_slice",
            fn_blob,
        )
        writeback = re.search(
            rf"ctx\.accounts\.{re.escape(name)}\b[^;]{{0,120}}(?:try_borrow_mut_data|data\.borrow_mut)",
            fn_blob,
        )
        if deser and writeback:
            rewritten.append(name)
    return rewritten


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


def _required_conjuncts(expr: str) -> List[str]:
    """Split only mandatory conditions. Never descend into negations or alternatives."""
    pending = [expr]
    required = []
    while pending:
        code = _strip_outer_parens(pending.pop())
        depth = start = 0
        parts = []
        for i, ch in enumerate(code):
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif depth == 0 and code.startswith("||", i):
                break
            elif depth == 0 and code.startswith("&&", i):
                parts.append(code[start:i])
                start = i + 2
        else:
            if parts:
                pending.extend(parts + [code[start:]])
            elif code:
                required.append(code)
    return required


_NON_KEY_META_FIELDS = frozenset({
    "owner",
    "lamports",
    "is_signer",
    "is_writable",
    "executable",
    "rent_epoch",
    "data",
    "data_len",
    "data_is_empty",
})


def _account_key_root(expr: str) -> Optional[str]:
    """Return account root if expr explicitly evaluates to that account's key."""
    s = _strip_outer_parens(expr).lstrip("&*").strip()
    if s.startswith("Some(") and s.endswith(")"):
        s = _strip_outer_parens(s[5:-1]).lstrip("&*").strip()
    m = re.fullmatch(
        r"([A-Za-z_]\w*)\s*\.\s*(?:to_account_info\s*\(\s*\)\s*\.\s*)?key(?:\s*\(\s*\))?",
        s,
    )
    return m.group(1) if m else None


def _split_top_level_binary(code: str, op: str) -> List[str]:
    """Split expression on top-level `&&` or `||` outside parens/brackets/braces."""
    parts: List[str] = []
    depth = 0
    start = 0
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and code.startswith(op, i):
            parts.append(code[start:i].strip())
            i += len(op)
            start = i
            continue
        i += 1
    if parts:
        parts.append(code[start:].strip())
    return parts


def _extract_leaf_equality_pairs(conj: str) -> List[Tuple[str, str]]:
    """Extract directed `(state_root, key_account)` pairs from a single equality leaf."""
    conj = _strip_outer_parens(conj)
    if not conj or conj.startswith("!"):
        return []
    # Split only on top-level `==` (not `!=`, `<=`, `>=`, or nested parens)
    eq_positions: List[int] = []
    depth = 0
    i = 0
    n = len(conj)
    while i < n - 1:
        ch = conj[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and conj[i : i + 2] == "==":
            prev_ch = conj[i - 1] if i > 0 else ""
            next_ch = conj[i + 2] if i + 2 < n else ""
            if prev_ch not in "=!<>":
                if next_ch != "=":
                    eq_positions.append(i)
                    i += 2
                    continue
        i += 1
    parts: Optional[Tuple[str, str]] = None
    if len(eq_positions) == 1:
        p = eq_positions[0]
        parts = (conj[:p].strip(), conj[p + 2 :].strip())
    elif len(eq_positions) == 0:
        method = re.fullmatch(r"(.+?)\s*\.\s*eq\s*\((.+)\)", conj, re.S)
        if method:
            parts = (method.group(1).strip(), method.group(2).strip())
    if not parts:
        return []
    pairs: List[Tuple[str, str]] = []
    for state, key in (parts, (parts[1], parts[0])):
        kroot = _account_key_root(key)
        if not kroot:
            continue
        norm_state = re.sub(r"\s*\.\s*", ".", state.strip())
        root = _extract_path_root(norm_state)
        if not root or root == kroot:
            continue
        stripped = _strip_outer_parens(norm_state).lstrip("&*").strip()
        if stripped.startswith("Some(") and stripped.endswith(")"):
            stripped = _strip_outer_parens(stripped[5:-1]).lstrip("&*").strip()
        segs = [seg.split("(")[0].strip() for seg in stripped.split(".")]
        if len(segs) >= 2 and segs[1] in _NON_KEY_META_FIELDS:
            continue
        pairs.append((root, kroot))
    return pairs


def _extract_equality_pairs(expr: str) -> List[Tuple[str, str]]:
    """Return directed pairs (state root, account whose key must match)."""
    code = _strip_anchor_error(strip_comments_and_strings(expr))
    pairs: List[Tuple[str, str]] = []
    for conj in _required_conjuncts(code):
        pairs.extend(_extract_leaf_equality_pairs(conj))
    return pairs


def _constraint_binds_linked(expr: str, linked: set, signer_names: set) -> bool:
    """Return True if every execution path through `expr` requires a linked account to match a signer key."""
    code = _strip_anchor_error(strip_comments_and_strings(expr))

    def eval_expr(sub: str) -> bool:
        sub = _strip_outer_parens(sub)
        if not sub or sub.startswith("!"):
            return False
        or_branches = _split_top_level_binary(sub, "||")
        if or_branches:
            return all(eval_expr(b) for b in or_branches)
        and_branches = _split_top_level_binary(sub, "&&")
        if and_branches:
            return any(eval_expr(b) for b in and_branches)
        return any(
            r1 in linked and r2 in signer_names
            for r1, r2 in _extract_leaf_equality_pairs(sub)
        )

    return eval_expr(code)


def _address_binding_root(addr_raw: str, st: Dict[str, Any], signer_names: set) -> Optional[str]:
    """Extract account root from `address = EXPR`, rejecting metadata fields like `.owner`."""
    code = _strip_anchor_error(strip_comments_and_strings(addr_raw)).strip()
    if not code:
        return None
    kroot = _account_key_root(code)
    if kroot:
        return kroot
    norm = re.sub(r"\s*\.\s*", ".", code)
    root = _extract_path_root(norm)
    if not root:
        return None
    stripped = _strip_outer_parens(norm).lstrip("&*").strip()
    if stripped.startswith("Some(") and stripped.endswith(")"):
        stripped = _strip_outer_parens(stripped[5:-1]).lstrip("&*").strip()
    segs = [seg.split("(")[0].strip() for seg in stripped.split(".")]
    if len(segs) >= 2 and segs[1] in _NON_KEY_META_FIELDS:
        return None
    if root in signer_names:
        field = _field_by_name(st, root)
        if not field or not re.search(r"(?<![A-Za-z])Account<", field.get("ty", "")):
            return None
    return root


def _seed_pubkey_roots(seeds_raw: str, field_names: Optional[set] = None) -> List[str]:
    """Account-level pubkeys inside a seeds list. Empty means constant-only."""
    code = strip_comments_and_strings(seeds_raw or "")
    fnames = field_names or set()
    roots: List[str] = []
    seen = set()
    consumed = [False] * len(code)

    def add(name: str) -> None:
        if name and name not in seen:
            seen.add(name)
            roots.append(name)

    def is_const_path_ident(name: str, end_idx: int) -> bool:
        if name in fnames:
            return False
        if re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
            return True
        if name in ("crate", "self", "super") and code[end_idx:].lstrip().startswith("::"):
            return True
        # Type::CONST_SEED prefix (e.g. State::SEED)
        if name[0].isupper() and code[end_idx:].lstrip().startswith("::"):
            return True
        return False

    def path_root_at(dot_idx: int) -> int:
        j = dot_idx
        while True:
            k = j - 1
            while k >= 0 and code[k].isspace():
                k -= 1
            if k < 0:
                return 0
            if code[k] == ")":
                depth = 1
                k -= 1
                while k >= 0 and depth:
                    if code[k] == ")":
                        depth += 1
                    elif code[k] == "(":
                        depth -= 1
                    k -= 1
                while k >= 0 and code[k].isspace():
                    k -= 1
                while k >= 0 and (code[k].isalnum() or code[k] == "_"):
                    k -= 1
                t = k
                while t >= 0 and code[t].isspace():
                    t -= 1
                if t >= 0 and code[t] == ".":
                    j = t
                    continue
                return k + 1
            while k >= 0 and (code[k].isalnum() or code[k] == "_"):
                k -= 1
            t = k
            while t >= 0 and code[t].isspace():
                t -= 1
            if t >= 0 and code[t] == ".":
                j = t
                continue
            return k + 1

    for match in re.finditer(r"\.\s*(?:key|as_ref|as_bytes|as_slice|to_bytes|to_le_bytes|to_be_bytes)\s*\(", code):
        start = path_root_at(match.start())
        ident = re.match(r"[A-Za-z_]\w*", code[start:])
        if not ident:
            continue
        name = ident.group(0)
        end = match.end()
        if name == "b" and code[start + 1:end].strip() == "":
            continue
        # A byte-string prefix survives as `b` plus the spaces left by the string.
        nxt = start + len(name)
        if name == "b" and nxt < len(code) and code[nxt] == " ":
            continue
        chain = code[start:end]
        # Reject non-key metadata accesses like authority.lamports().to_le_bytes() or authority.is_signer
        meta_m = re.search(r"\.\s*([A-Za-z_]\w*)", chain)
        if meta_m and meta_m.group(1) in _NON_KEY_META_FIELDS:
            add("__non_key_meta__")
        elif not is_const_path_ident(name, nxt):
            add(name)
        for idx in range(start, min(end, len(consumed))):
            consumed[idx] = True
    i = 0
    while i < len(code):
        if consumed[i]:
            i += 1
            continue
        ident = re.match(r"[A-Za-z_]\w*", code[i:])
        if ident and (i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_")) and code[i - 1:i] != ".":
            name = ident.group(0)
            nxt = i + len(name)
            if not (name == "b" and nxt < len(code) and code[nxt] == " "):
                if not is_const_path_ident(name, nxt):
                    tail = code[nxt:]
                    meta_m = re.match(r"\s*\.\s*([A-Za-z_]\w*)", tail)
                    if meta_m and meta_m.group(1) in _NON_KEY_META_FIELDS:
                        add("__non_key_meta__")
                    else:
                        add(name)
            i = nxt
        else:
            i += 1
    return roots


def _field_by_name(st: Dict[str, Any], name: str) -> Optional[Dict[str, Any]]:
    for field in st.get("fields", []):
        if field.get("name") == name:
            return field
    return None


def _signer_names(st: Dict[str, Any]) -> set:
    return {
        f["name"] for f in st.get("fields", [])
        if _is_signer_enforced(f.get("attrs", []), f.get("ty", ""))
    }


def _own_seeds_bind(st: Dict[str, Any], field_name: str, visiting: set) -> bool:
    """True when this field's own seeds are constant or every pubkey is signer-bound.

    A seed that only names the account itself does not count. `has_one` is not
    consulted here; the caller still accepts a direct signer `has_one`.
    """
    field = _field_by_name(st, field_name)
    if not field:
        return False
    raws = [a.get("kv", {}).get("seeds", "") for a in field.get("attrs", [])]
    raws = [raw for raw in raws if raw]
    if not raws:
        return False
    signers = _signer_names(st)
    field_names = {f["name"] for f in st.get("fields", [])}

    def root_bound(root: str) -> bool:
        if root in signers:
            return True
        if root in visiting or _field_by_name(st, root) is None:
            return False
        return _is_bound_to_signer(st, root, visiting)

    for raw in raws:
        roots = _seed_pubkey_roots(raw, field_names)
        if not roots:
            return True
        others = [root for root in roots if root != field_name]
        if others and all(root_bound(root) for root in others):
            return True
    return False


def _is_bound_to_signer(st: Dict[str, Any], target_name: str, visiting: Optional[set] = None) -> bool:
    """Check the account itself and sibling constraints for a mandatory signer binding."""
    cur_visiting = set(visiting) if visiting is not None else set()
    if target_name in cur_visiting:
        return False
    cur_visiting.add(target_name)
    # Constant seeds and signer-bound seed pubkeys live on the account itself.
    # The sibling scan below skips this field, so it cannot see them.
    if _own_seeds_bind(st, target_name, cur_visiting):
        return True
    fields = st.get("fields", [])
    signer_names = _signer_names(st)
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
                addr_list = a.get("addresses") or ([kv["address"]] if kv.get("address") else [])
                for addr_raw in addr_list:
                    addr_root = _address_binding_root(addr_raw, st, signer_names)
                    if addr_root:
                        if sname in linked and addr_root in signer_names:
                            return True
                        if (
                            sname in linked
                            and addr_root not in signer_names
                            and addr_root != sname
                            and _is_bound_to_signer(st, addr_root, cur_visiting)
                        ):
                            return True
                        if sname not in linked and addr_root in linked:
                            linked.add(sname)
                            changed = True
                ho_list = a.get("has_ones") or ([kv["has_one"]] if kv.get("has_one") else [])
                if ho_list and not _is_untyped_field(sf):
                    for has_one_raw in ho_list:
                        ho_ident = _strip_anchor_error(strip_comments_and_strings(has_one_raw)).strip()
                        if re.fullmatch(r"[A-Za-z_]\w*", ho_ident):
                            # Only an enforced signer closes SOL-002. A has_one
                            # chain through another Account still leaves the mut account writable by a non-signer.
                            if sname in linked and ho_ident in signer_names:
                                return True
                            if sname not in linked and ho_ident in linked:
                                linked.add(sname)
                                changed = True
                for cons_raw in a.get("constraints", []):
                    if _constraint_binds_linked(cons_raw, linked, signer_names):
                        return True
                    for r1, r2 in _extract_equality_pairs(cons_raw):
                        if r1 in linked and r2 in signer_names:
                            return True
                        if sname not in linked and ((r1 == sname and r2 in linked) or (r2 == sname and r1 in linked)):
                            linked.add(sname)
                            changed = True
    for sf in fields:
        # Ancestors already on this proof cannot vouch for a seed pubkey.
        # Otherwise `vault` seeds that name `mint` make `mint` look bound.
        if sf["name"] in cur_visiting:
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
    fn_body: str = "",
) -> bool:
    """Return True if raw invoke/invoke_signed targets a typed or address-pinned program."""
    invoke_abs = line_offset + invoke_match_start
    call_start = clean_source.find("(", invoke_abs)
    if call_start == -1:
        return False
    call_text = _extract_call_text(clean_source, call_start)
    if _inline_pinned_invoke(call_text, fn_body, ctx_fields):
        return True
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

    # A close destination controls rent recovery, not access to keyed state.
    keyed_states = {
        name for name, body in re.findall(r"\bstruct\s+(\w+)\s*\{([^{}]*)\}", clean_source)
        if re.search(r"\bPubkey\b", body)
    } if "close" in clean_source else set()

    # SOL-001/002/004A/007/010/011/013 (per-struct and per-field)
    for st in parsed["accounts_structs"]:
        related_fns = _funcs_for_struct(parsed, st["name"])
        init_handlers = ctx.get("handlers_by_context", {}).get(st["name"], related_fns)
        related_blob = "\n".join(fn.get("body") or "" for fn in related_fns)
        field_map = {sf["name"]: sf for sf in st["fields"]}
        cpi_peers: set = set()
        cpi_auths: set = set()
        for rel_fn in related_fns:
            cpi_info = _pinned_validating_cpi(rel_fn.get("body") or "", field_map)
            cpi_peers |= cpi_info["peers"]
            cpi_auths |= cpi_info["authorities"]
        struct_blob_parts: List[str] = []
        for sf in st["fields"]:
            for attr in sf.get("attrs", []):
                struct_blob_parts.append(attr.get("raw") or "")
                struct_blob_parts.extend(attr.get("kv", {}).values())
        struct_blob = "\n".join(struct_blob_parts)
        for f in st["fields"]:
            fname = f["name"]
            ftype = f["ty"]
            attrs = f.get("attrs", [])
            line = f["line"]
            snippet = f.get("raw") or _raw_line(raw_lines, line)

            proofs = _manual_account_proofs(fname, related_blob)
            if init_handlers and all(_has_borsh_guard(fn.get("body") or "", fname) for fn in init_handlers):
                proofs.add("borsh_guard")
            if fname in cpi_peers:
                proofs.add("cpi_peer")
            if fname in cpi_auths:
                proofs.add("cpi_authority")

            # SOL-001: Unchecked Signer / Authority Account
            if (
                AUTH_NAME_RE.search(fname)
                and ("AccountInfo" in ftype or "UncheckedAccount" in ftype)
                and not _is_signer_enforced(attrs, ftype)
                and not _is_pda_lookup_key_only(st, f)
                and not _sol001_proven(proofs)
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

            # SOL-012B applies to every handler sharing this account context.
            if (_has_constraint(attrs, "init_if_needed")
                    and not any(key.startswith(("associated_token::", "token::"))
                                for attr in attrs for key in attr.get("kv", {}))
                    and not re.search(r"\b(?:TokenAccount|Mint)\b", ftype)
                    and (not init_handlers or not all(_has_init_guard(fn["body"], fname) for fn in init_handlers))):
                findings.append({
                    "rule_id": "SOL-012",
                    "severity": "CRITICAL",
                    "title": f"Re-Initialization Risk via `init_if_needed` on `{st['name']}.{fname}`",
                    "line": line,
                    "file": filename,
                    "snippet": snippet,
                    "root_cause": f"`{fname}` permits reuse of existing state without a verified rejection of initialized accounts.",
                    "fix": "Use strict `init` or reject initialized state before writing and set the initialization flag.",
                })

            # SOL-002: Mutable Account<'info, T> without a signer binding.
            # Bare `init` still suppresses: it cannot rewrite an existing account.
            # `init_if_needed` (which implies mutability in Anchor even without `mut`),
            # `has_one`, `address`, and `seeds` bind only when `_is_bound_to_signer`
            # accepts the expression.
            is_mut = any(_flag_name(fl) in ("mut", "init_if_needed") for a in attrs for fl in a.get("flags", []))
            if (
                re.search(r"(?<![A-Za-z])Account<", ftype)
                and is_mut
                and not _has_constraint(attrs, "init")
                and (not _has_constraint(attrs, "close")
                     or any(name in keyed_states for name in re.findall(r"\w+", ftype)))
                and not _is_bound_to_signer(st, fname)
                and not any(t in ftype for t in ("TokenAccount", "Mint", "AssociatedTokenAccount"))
            ):
                signer_field = next((sf for sf in st["fields"]
                                     if _is_signer_enforced(sf.get("attrs", []), sf["ty"])), None)
                raw_authority = next((sf for sf in st["fields"]
                                      if sf["name"] == "authority" and sf["name"] != fname
                                      and re.search(r"\b(?:AccountInfo|UncheckedAccount)\b", sf["ty"])), None)
                if _has_constraint(attrs, "init_if_needed"):
                    fix = (
                        "Bind `init_if_needed` account with signer-scoped PDA "
                        "`seeds = [..., <signer>.key().as_ref()], bump` or replace with `init`."
                    )
                elif signer_field:
                    fix = (
                        f"Add `has_one = {signer_field['name']}` to the account constraints "
                        f"and require `{signer_field['name']}` to sign."
                    )
                elif raw_authority:
                    fix = "Add `has_one = authority` and change `authority` to `Signer<'info>`."
                else:
                    fix = "Add `has_one = authority` to the account constraints and require `authority` to sign."
                findings.append({
                    "rule_id": "SOL-002",
                    "severity": "CRITICAL",
                    "title": f"Missing Ownership / `has_one` Constraint on Mutable `{st['name']}.{fname}`",
                    "line": line,
                    "file": filename,
                    "snippet": snippet,
                    "root_cause": f"Mutable state account `{fname}` (`{ftype}`) has no `has_one`, `seeds`, or `constraint` binding it to an authorized signer, enabling unauthorized state mutation or account substitution.",
                    "fix": fix,
                })

            # SOL-004A: Untyped Program Account in Accounts struct
            if (
                any(k in fname.lower() for k in ("program", "dex", "amm", "token_prog"))
                and ("UncheckedAccount" in ftype or "AccountInfo" in ftype)
                and not _has_constraint(attrs, "address")
                and "address" not in proofs
            ):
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
                # `close = destination` makes `destination` a lamport sink. Anchor's
                # recommended close does not require a typed account or CHECK there.
                if not has_check and fname not in _close_target_names(st) and not _sol007_proven(proofs):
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

            # SOL-013: raw AccountInfo named like a sysvar, with no address constraint or runtime ID check
            sv_kind = _SYSVAR_KIND.get(fname.lower())
            if (
                sv_kind
                and _is_raw_untyped_account(ftype)
                and not _has_constraint(attrs, "address")
                and not _sysvar_checked_in_body(sv_kind, related_blob)
            ):
                sv_ty = _SYSVAR_RUST_TYPE[sv_kind]
                findings.append({
                    "rule_id": "SOL-013",
                    "severity": "HIGH",
                    "title": f"Unverified Sysvar Account `{st['name']}.{fname}` (Sysvar Spoofing)",
                    "line": line,
                    "file": filename,
                    "snippet": snippet,
                    "root_cause": f"Sysvar `{fname}` is declared as raw `{ftype}` without `Sysvar<'info, {sv_ty}>`, `#[account(address = ...)]`, or a runtime `sysvar::{sv_kind}::ID` / `check_id` comparison. An attacker can pass a spoofed account containing forged {sv_kind} data.",
                    "fix": f"Replace with `pub {fname}: Sysvar<'info, {sv_ty}>,` or compare `ctx.accounts.{fname}.key()` to `sysvar::{sv_kind}::ID`.",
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

        # SOL-011: two mutable accounts of the same custom type with no alias guard
        by_inner: Dict[str, List[Dict[str, Any]]] = {}
        for f in st["fields"]:
            inner = _account_inner_type(f.get("ty", ""))
            if inner:
                by_inner.setdefault(inner, []).append(f)
        for inner_ty, group in by_inner.items():
            if len(group) < 2:
                continue
            mutated = [f for f in group if _field_is_mutated(f["name"], f, related_blob)]
            if len(mutated) < 2:
                continue
            emitted_inner = False
            for i, fa in enumerate(mutated):
                if emitted_inner:
                    break
                for fb in mutated[i + 1:]:
                    if _alias_pair_guarded(fa["name"], fb["name"], struct_blob, related_blob):
                        continue
                    if _has_constraint(fa.get("attrs", []), "init", "address") or _has_constraint(fb.get("attrs", []), "init", "address"):
                        continue
                    seeds_a = _seeds_norm(fa)
                    seeds_b = _seeds_norm(fb)
                    if seeds_a and seeds_b and seeds_a != seeds_b:
                        continue
                    findings.append({
                        "rule_id": "SOL-011",
                        "severity": "HIGH",
                        "title": f"Duplicate Mutable Accounts `{fa['name']}` & `{fb['name']}` (`{inner_ty}`) in `{st['name']}`",
                        "line": fa["line"],
                        "file": filename,
                        "snippet": fa.get("raw") or _raw_line(raw_lines, fa["line"]),
                        "root_cause": f"Both `{fa['name']}` and `{fb['name']}` are mutable `Account<'info, {inner_ty}>` fields with no aliasing constraint (`{fa['name']}.key() != {fb['name']}.key()`). Passing the same account twice causes stale-deserialization overwrite or double-crediting.",
                        "fix": f"Add `#[account(constraint = {fa['name']}.key() != {fb['name']}.key() @ ErrorCode::DuplicateAccount)]` or `require_keys_neq!({fa['name']}.key(), {fb['name']}.key())`.",
                    })
                    emitted_inner = True
                    break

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

    pda_sharing_emitted: set = set()
    init_rewrite_emitted: set = set()
    program_has_force_defund = bool(FORCE_DEFUND_GUARD_RE.search(clean_source))
    enum_interior = _enum_interior_lines(clean_lines)

    for idx, code in enumerate(clean_lines, 1):
        snippet = _raw_line(raw_lines, idx)
        fn = _enclosing_function(parsed["functions"], idx)
        fn_body = fn["body"] if fn else clean_source
        fn_key = fn["start_line"] if fn else 0
        ctx_struct_name = _extract_context_struct_name(fn)
        ctx_fields = structs_by_name.get(ctx_struct_name, {}) if ctx_struct_name else {}

        # SOL-012: manual Borsh rewrite of an untyped account with no init guard
        if fn and fn_key not in init_rewrite_emitted and "try_from_slice" in code:
            init_rewrite_emitted.add(fn_key)
            for acct in _manual_rewrite_accounts(fn_body):
                if _has_init_guard(fn_body, acct, manual=True):
                    continue
                field = ctx_fields.get(acct)
                if field is None:
                    for st in local_structs:
                        field = next((sf for sf in st["fields"] if sf["name"] == acct), None)
                        if field is not None:
                            break
                if not field or not _is_raw_untyped_account(field.get("ty", "")):
                    continue
                if _has_constraint(field.get("attrs", []), "init"):
                    continue
                findings.append({
                    "rule_id": "SOL-012",
                    "severity": "CRITICAL",
                    "title": f"Missing Initialization Guard on Manual Account Write (`{acct}`)",
                    "line": idx,
                    "file": filename,
                    "snippet": snippet,
                    "root_cause": f"`{fn['name']}` deserializes and re-serializes raw AccountInfo `{acct}` without Anchor `#[account(init, ...)]` or an `is_initialized` / discriminator check, so a caller can overwrite an existing account's authority.",
                    "fix": f"Use `#[account(init, payer = authority, space = 8 + State::INIT_SPACE)] pub {acct}: Account<'info, State>,` or reject already-initialized accounts before writing.",
                })

        # SOL-003: Unchecked arithmetic on financial state variable
        if FINANCIAL_VAR_RE.search(code) and (arith := ARITH_ASSIGN_RE.search(code)) and not CHECKED_ARITH_RE.search(code):
            op = arith["binary"] or arith["compound"]
            method = {"+": "checked_add", "-": "checked_sub", "*": "checked_mul", "/": "checked_div"}[op]
            rhs = code[arith.end():].split(";", 1)[0].strip() or "rhs"
            findings.append({
                "rule_id": "SOL-003",
                "severity": "HIGH",
                "title": "Unchecked Arithmetic on Financial State Variable",
                "line": idx,
                "file": filename,
                "snippet": snippet,
                "root_cause": "Rust release builds (default in `cargo build-sbf` unless `overflow-checks = true`) wrap integer overflow/underflow silently, allowing balance wrap-around to `u64::MAX`.",
                "fix": f"Use `.{method}({rhs}).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?` and set `overflow-checks = true` in `Cargo.toml`.",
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
        writes_closed_disc = "CLOSED_ACCOUNT_DISCRIMINATOR" in fn_body
        # Writing the closed discriminator is not enough: Anchor re-serializes a
        # typed `Account<T>` on exit unless a later instruction refuses to move
        # lamports unless the discriminator is still CLOSED (force-defund).
        revival_open = (not writes_closed_disc) or (not program_has_force_defund)
        if (
            re.search(r"lamports\.borrow_mut\(\)\s*=\s*0", code)
            and revival_open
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
                "root_cause": "Zeroing lamports manually without Anchor `close = ...` leaves the account revivable: refunded lamports in the same transaction restore rent exemption, and a typed `Account<T>` re-serializes stale data on exit unless a force-defund path checks `CLOSED_ACCOUNT_DISCRIMINATOR` before moving lamports.",
                "fix": "Use Anchor's declarative `#[account(mut, close = destination)]`. If you must close manually, zero data, write `CLOSED_ACCOUNT_DISCRIMINATOR`, and ship a `force_defund` instruction that rejects any account whose discriminator is not closed.",
            })

        # SOL-010B: CPI signer seeds scoped only by a shared mint (PDA sharing).
        if fn_key not in pda_sharing_emitted and _has_shared_mint_pda_signer(fn_body) and (
            "with_signer" in code or "invoke_signed" in code
        ):
            pda_sharing_emitted.add(fn_key)
            findings.append({
                "rule_id": "SOL-010",
                "severity": "HIGH",
                "title": "Shared PDA Signer Seeds (Mint-Scoped Authority Collision)",
                "line": idx,
                "file": filename,
                "snippet": snippet,
                "root_cause": "`with_signer` derives its PDA from a shared mint (`.mint.as_ref()`) and no unique authority or withdraw-destination key. Every pool for that mint shares one signer, so one pool can sign transfers for another.",
                "fix": "Bind the pool with `seeds = [withdraw_destination.key().as_ref()], bump = pool.bump` and sign with that same unique key, not the mint alone.",
            })

        # SOL-004B: Raw invoke() with dynamic instruction program_id (same rule family SOL-004)
        m_inv = re.search(r"\binvoke(?:_signed)?\s*\(", code)
        fn_start_offset = clean_starts[fn["start_line"] - 1] if fn and 1 <= fn["start_line"] <= len(clean_starts) else 0
        if (
            m_inv
            and "CpiContext::new" not in fn_body
            and not _is_typed_raw_invoke(clean_source, clean_starts[idx - 1], m_inv.start(), fn_start_offset, ctx_fields, fn_body)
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

        # SOL-008A: Dangerous Token-2022 extensions (TransferHook / PermanentDelegate).
        # Skip #[error_code] enum variants and ErrorCode:: paths. Those names are not
        # extension configuration (Orca whirlpool errors.rs false positives).
        m_ext = DANGEROUS_T2022_RE.search(code)
        if (
            m_ext
            and fn is not None
            and idx not in enum_interior
            and _t2022_extension_mention_is_operational(code)
        ):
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


def _cargo_release_overflow(data: Dict[str, Any]) -> Optional[bool]:
    """Return [profile.release] overflow-checks, or None when the key is absent.

    Rust's release profile defaults to overflow-checks = false. Dev/test
    profiles do not change release SBF / `anchor build` bytecode.
    """
    profile = data.get("profile")
    if not isinstance(profile, dict):
        return None
    release = profile.get("release")
    if not isinstance(release, dict):
        return None
    val = release.get("overflow-checks")
    if isinstance(val, bool):
        return val
    return None


def release_overflow_checks_enabled(start: str) -> bool:
    """True when Cargo's effective release profile enables overflow checks.

    Cargo reads [profile.*] only from the workspace root. A member manifest's
    [profile.release] is ignored while that package is in a workspace. If no
    [workspace] ancestor exists, the nearest package manifest applies.
    The walk stops at a `.git` directory so a benchmark snippet cannot inherit
    an unrelated parent crate.
    """
    cur = os.path.abspath(start)
    if os.path.isfile(cur):
        cur = os.path.dirname(cur)
    nearest: Optional[Dict[str, Any]] = None
    workspace: Optional[Dict[str, Any]] = None
    for _ in range(16):
        cargo = os.path.join(cur, "Cargo.toml")
        if os.path.isfile(cargo):
            try:
                with open(cargo, "rb") as fh:
                    data = tomllib.load(fh)
            except (OSError, tomllib.TOMLDecodeError):
                data = None
            if isinstance(data, dict):
                if nearest is None:
                    nearest = data
                ws = data.get("workspace")
                if isinstance(ws, dict):
                    workspace = data
                    break
        if os.path.isdir(os.path.join(cur, ".git")):
            break
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    chosen = workspace if workspace is not None else nearest
    if not isinstance(chosen, dict):
        return False
    return _cargo_release_overflow(chosen) is True


def _files_with_release_overflow_checks(
    files: Dict[str, str],
    files_or_dir: Any,
    source_root: Optional[str],
) -> set:
    """Relative report filenames whose on-disk crate enables release overflow checks."""
    names: set = set()

    def consider(name: str, abs_path: str) -> None:
        if abs_path and os.path.isfile(abs_path) and release_overflow_checks_enabled(abs_path):
            names.add(name)

    if isinstance(files_or_dir, (str, os.PathLike)):
        base = os.path.abspath(os.fspath(files_or_dir))
        if os.path.isdir(base):
            for rel in files:
                consider(rel, os.path.join(base, rel))
        elif os.path.isfile(base):
            for rel in files:
                consider(rel, base)
    root = os.path.abspath(source_root) if source_root else None
    if root and os.path.isdir(root):
        for rel in files:
            if os.path.isabs(rel):
                consider(rel, rel)
            else:
                consider(rel, os.path.join(root, rel))
    elif not isinstance(files_or_dir, (str, os.PathLike)):
        for rel in files:
            if os.path.isabs(rel):
                consider(rel, rel)
    return names


def _normalize_files(files_or_dir: Any, warnings: List[str]) -> Dict[str, str]:
    if isinstance(files_or_dir, (str, os.PathLike)):
        files, gaps = collect_project_sources(os.fspath(files_or_dir))
        warnings.extend(gaps)
        return files
    files: Dict[str, str] = {}

    def add(name: str, source: str) -> None:
        if name in files:
            warnings.append(f"{name} — duplicate source path.")
        files[name] = source

    if isinstance(files_or_dir, dict):
        for k, v in files_or_dir.items():
            add(str(k), str(v))
    elif isinstance(files_or_dir, (list, tuple)):
        for item in files_or_dir:
            if isinstance(item, dict):
                name = str(item.get("filename") or item.get("path") or item.get("name") or "lib.rs")
                add(name, str(item.get("source") if item.get("source") is not None else item.get("content", "")))
            elif isinstance(item, (tuple, list)) and len(item) >= 2:
                add(str(item[0]), str(item[1]))
            elif isinstance(item, (str, os.PathLike)):
                sources, gaps = collect_project_sources(os.fspath(item))
                warnings.extend(gaps)
                for rel, src in sources.items():
                    add(rel, src)
            else:
                warnings.append("Unrecognized source entry.")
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


def apply_review_status(report: Dict[str, Any], warnings: Optional[List[str]] = None) -> None:
    """Withhold grades on partial scans, including JSON consumed outside Studio."""
    if warnings:
        report.setdefault("scope_warnings", []).extend(warnings)
    repo = report.get("repo", {})
    if (not report.get("files_scanned") or report.get("parse_warnings")
            or report.get("scope_warnings") or report.get("sol003_suppressed")
            or repo.get("scope_warnings") or repo.get("truncated")):
        report.update(grade="REVIEW", security_score=None)


def audit_anchor_project(files_or_dir: Any, *, source_root: Optional[str] = None) -> Dict[str, Any]:
    warnings: List[str] = []
    files = _normalize_files(files_or_dir, warnings)
    if not files:
        report = _finalize([], {}, 0, "<empty>")
        apply_review_status(report, warnings)
        return report

    ctx: Dict[str, Any] = {
        "seen_seeds": {},
        "structs_by_name": {},
        "handlers_by_context": {},
    }
    parsed_map: Dict[str, Dict[str, Any]] = {}
    lines_by_file: Dict[str, List[str]] = {}
    total_lines = 0

    for filename, source in files.items():
        parsed = parse_source(source, filename)
        parsed_map[filename] = parsed
        lines_by_file[filename] = parsed["lines"]
        total_lines += len(parsed["lines"])
        for fn in parsed["functions"]:
            context = _extract_context_struct_name(fn)
            if context:
                ctx["handlers_by_context"].setdefault(context, []).append(fn)
        for st in parsed["accounts_structs"]:
            ctx["structs_by_name"][st["name"]] = {f["name"]: f for f in st["fields"]}

    findings: List[Dict[str, Any]] = []
    for filename, source in files.items():
        findings.extend(_collect_findings_for_source(source, filename, parsed=parsed_map[filename], ctx=ctx))
    findings.extend(_seed_collision_findings(ctx["seen_seeds"], lines_by_file))
    covered = _files_with_release_overflow_checks(files, files_or_dir, source_root)
    suppressed = []
    if covered:
        kept: List[Dict[str, Any]] = []
        for finding in findings:
            if finding.get("rule_id") == "SOL-003" and finding.get("file") in covered:
                suppressed.append({"file": finding["file"], "line": finding["line"]})
                continue
            kept.append(finding)
        findings = kept
    report = _finalize(findings, files, total_lines, next(iter(files)))
    report["scope_warnings"] = [
        f"{name} — Rust scope could not be confirmed ({parsed['scope_problem']}). "
        "Check the source or rerun with Rust syn."
        for name, parsed in parsed_map.items() if parsed["scope_problem"]
    ]
    if covered:
        # Silent wrap is the SOL-003 threat. Release overflow-checks panic instead.
        report["release_overflow_checks"] = True
        report["sol003_suppressed"] = len(suppressed)
        if suppressed:
            report["sol003_suppressed_locations"] = suppressed
    apply_review_status(report, warnings)
    return report


def audit_anchor_source(source: str, filename: str = "lib.rs") -> Dict[str, Any]:
    return audit_anchor_project({filename: source})
