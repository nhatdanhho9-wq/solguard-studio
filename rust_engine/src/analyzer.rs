use crate::model::{
    AccountFieldNode, AccountGraph, AccountStructNode, AttackPath, AuditReport, ConstraintEdge,
    Finding, InstructionNode, Severity, SuppressedLocation,
};
use crate::parser::{
    parse_rust_source, ParsedAccountAttr, ParsedAccountsStruct, ParsedField, ParsedFile,
    ParsedFunction, ParsedStateStruct,
};
use std::collections::{BTreeMap, HashMap, HashSet};

fn is_auth_field_name(name: &str) -> bool {
    let low = name.to_lowercase();
    low.contains("authority")
        || low.contains("admin")
        || low.contains("owner")
        || low.contains("signer")
        || low.contains("payer")
}

fn is_program_field_name(name: &str) -> bool {
    let low = name.to_lowercase();
    low.contains("program")
        || low.contains("dex")
        || low.contains("amm")
        || low.contains("token_prog")
}

fn field_needle(field: &str, suffix: &str) -> String {
    format!("accounts.{field}.{suffix}")
}

fn window_has_call(body: &str, call: &str, field: &str) -> bool {
    let needle = format!("accounts.{field}");
    let mut start = 0;
    while let Some(rel) = body[start..].find(call) {
        let i = start + rel;
        let end = (i + call.len() + 160).min(body.len());
        let window = &body[i..end];
        if let Some(paren) = window.find('(') {
            if window[paren..].contains(&needle) {
                return true;
            }
        }
        start = i + call.len();
        if start >= body.len() {
            break;
        }
    }
    false
}

fn address_pinned(body: &str, field: &str) -> bool {
    let key = field_needle(field, "key");
    let mut start = 0;
    while let Some(rel) = body[start..].find(&key) {
        let i = start + rel;
        let lo = i.saturating_sub(96);
        let hi = (i + key.len() + 96).min(body.len());
        let window = &body[lo..hi];
        let has_id = window.contains("::ID") || window.contains("sysvar::");
        let has_cmp = window.contains("==")
            || window.contains("!=")
            || window.contains("require_eq")
            || window.contains("require_keys_eq");
        if has_id && has_cmp {
            let before = &body[lo..i];
            if before.contains("find_program_address") && !window.contains("require_eq") {
                start = i + key.len();
                continue;
            }
            return true;
        }
        start = i + key.len();
        if start >= body.len() {
            break;
        }
    }
    false
}

fn manual_proofs(body: &str, field: &str) -> HashSet<&'static str> {
    let mut proofs = HashSet::new();
    if body.contains(&field_needle(field, "is_signer")) {
        proofs.insert("signer");
    }
    if body.contains(&field_needle(field, "owner")) {
        proofs.insert("program_owner");
    }
    if address_pinned(body, field) {
        proofs.insert("address");
    }
    if body.contains(&format!("accounts.{field}.lamports.borrow_mut()")) {
        proofs.insert("lamport_sink");
    }
    if proofs.contains("program_owner") && window_has_call(body, "unpack", field) {
        proofs.insert("spl_owner");
    }
    if body.contains("CLOSED_ACCOUNT_DISCRIMINATOR") && body.contains("discriminator") && body.contains("!=") {
        let bind = format!("accounts.{field}");
        if let Some(rel) = body.find(&bind) {
            let end = (rel + 500).min(body.len());
            if body[rel..end].contains("try_borrow_data") {
                proofs.insert("closed_guard");
            }
        }
    }
    proofs
}

fn sol001_proven(proofs: &HashSet<&'static str>) -> bool {
    proofs.contains("signer") || proofs.contains("cpi_authority")
}

fn sol007_proven(proofs: &HashSet<&'static str>) -> bool {
    proofs.contains("signer")
        || proofs.contains("address")
        || proofs.contains("lamport_sink")
        || proofs.contains("borsh_guard")
        || proofs.contains("spl_owner")
        || proofs.contains("closed_guard")
        || proofs.contains("cpi_peer")
}

fn spl_authority_index(name: &str) -> Option<usize> {
    match name {
        "transfer" | "mint_to" | "mint_to_checked" | "burn" | "burn_checked" | "approve" => Some(3),
        "transfer_checked" | "approve_checked" => Some(4),
        _ => None,
    }
}

fn split_top_level(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut buf = String::new();
    let mut depth = 0i32;
    for ch in text.chars() {
        match ch {
            '(' | '[' | '{' => {
                depth += 1;
                buf.push(ch);
            }
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                buf.push(ch);
            }
            ',' if depth == 0 => {
                let part = buf.trim().to_string();
                if !part.is_empty() {
                    parts.push(part);
                }
                buf.clear();
            }
            _ => buf.push(ch),
        }
    }
    let tail = buf.trim().to_string();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn extract_balanced_inner(text: &str, open_paren: usize) -> String {
    let bytes = text.as_bytes();
    if open_paren >= bytes.len() || bytes[open_paren] != b'(' {
        return String::new();
    }
    let mut depth = 0i32;
    for i in open_paren..bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return text[open_paren + 1..i].to_string();
                }
            }
            _ => {}
        }
    }
    text[open_paren + 1..].to_string()
}

fn ctx_field_in_arg(arg: &str) -> Option<String> {
    let key = "ctx.accounts.";
    let idx = arg.find(key)?;
    let rest = &arg[idx + key.len()..];
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn rewrites_program_id(body: &str) -> bool {
    body.contains(".program_id=") || body.contains(".program_id =")
}

fn trusts_raw_bytes(body: &str, field: &str) -> bool {
    let acct = format!("accounts.{field}");
    [
        format!("{acct}.data.borrow"),
        format!("{acct}.lamports.borrow"),
        format!("{acct}.try_borrow"),
        format!("{acct}.assign"),
        format!("{acct}.realloc"),
    ]
    .iter()
    .any(|n| body.contains(n))
}

fn program_arg_pinned(arg: &str, prefix: &str, typed: &HashSet<String>) -> bool {
    if arg.contains("spl_token::ID")
        || arg.contains("spl_token_2022::ID")
        || arg.contains("system_program::ID")
    {
        return true;
    }
    let Some(field) = ctx_field_in_arg(arg) else {
        return false;
    };
    typed.contains(&field) || address_pinned(prefix, &field)
}

struct PinnedCpi {
    peers: HashSet<String>,
    authorities: HashSet<String>,
}

fn scan_spl_instruction(body: &str, from: usize) -> Option<(usize, String, usize)> {
    let markers = ["spl_token::instruction::", "spl_token_2022::instruction::"];
    let rest = body.get(from..)?;
    let mut best: Option<(usize, usize)> = None;
    for marker in markers {
        if let Some(rel) = rest.find(marker) {
            let abs = from + rel;
            if best.map(|(pos, _)| abs < pos).unwrap_or(true) {
                best = Some((abs, marker.len()));
            }
        }
    }
    let (abs, mlen) = best?;
    let after = &body[abs + mlen..];
    let name: String = after
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    let mut paren = abs + mlen + name.len();
    let bytes = body.as_bytes();
    while paren < bytes.len() && bytes[paren].is_ascii_whitespace() {
        paren += 1;
    }
    if paren >= bytes.len() || bytes[paren] != b'(' {
        return None;
    }
    Some((abs, name, paren))
}

fn pinned_validating_cpi(body: &str, typed: &HashSet<String>) -> PinnedCpi {
    let mut peers = HashSet::new();
    let mut authorities = HashSet::new();
    if body.is_empty() || rewrites_program_id(body) {
        return PinnedCpi { peers, authorities };
    }
    let mut from = 0usize;
    while let Some((abs, name, paren)) = scan_spl_instruction(body, from) {
        from = paren + 1;
        let Some(auth_idx) = spl_authority_index(&name) else {
            continue;
        };
        let inner = extract_balanced_inner(body, paren);
        let args = split_top_level(&inner);
        if args.is_empty() || !program_arg_pinned(&args[0], &body[..abs], typed) {
            continue;
        }
        for (i, arg) in args.iter().enumerate() {
            if i == 0 {
                continue;
            }
            let Some(field) = ctx_field_in_arg(arg) else {
                continue;
            };
            if trusts_raw_bytes(body, &field) {
                continue;
            }
            if i == auth_idx {
                authorities.insert(field.clone());
            }
            peers.insert(field);
        }
    }
    PinnedCpi { peers, authorities }
}

fn invoke_args_program_pinned(raw_args: &str, body: &str, typed: &HashSet<String>) -> bool {
    if rewrites_program_id(body) {
        return false;
    }
    if raw_args.contains("system_instruction::") {
        return true;
    }
    let Some((abs, _name, paren)) = scan_spl_instruction(raw_args, 0) else {
        return false;
    };
    let inner = extract_balanced_inner(raw_args, paren);
    let args = split_top_level(&inner);
    if args.is_empty() {
        return false;
    }
    let prefix = scan_spl_instruction(body, 0)
        .map(|(body_abs, _, _)| &body[..body_abs])
        .unwrap_or(body);
    let _ = abs;
    program_arg_pinned(&args[0], prefix, typed)
}

fn sysvar_canonical_name(name: &str) -> Option<&'static str> {
    let low = name.to_lowercase();
    if low == "rent" || low == "rent_sysvar" || low == "sysvar_rent" {
        Some("rent")
    } else if low == "clock" || low == "clock_sysvar" || low == "sysvar_clock" {
        Some("clock")
    } else if low == "slot_hashes" || low == "slothashes" {
        Some("slot_hashes")
    } else if low == "instructions"
        || low == "ix_sysvar"
        || low == "instructions_sysvar"
        || low == "sysvar_instructions"
    {
        Some("instructions")
    } else if low == "stake_history" {
        Some("stake_history")
    } else if low == "epoch_schedule" {
        Some("epoch_schedule")
    } else {
        None
    }
}

fn is_financial_ident(ident: &str) -> bool {
    let low = ident.to_lowercase();
    matches!(
        low.as_str(),
        "balance"
            | "balances"
            | "amount"
            | "amounts"
            | "lamports"
            | "supply"
            | "shares"
            | "share"
            | "fee"
            | "fees"
            | "principal"
            | "collateral"
            | "debt"
            | "liquidity"
            | "reserve"
            | "reserves"
            | "deposited"
            | "withdrawn"
            | "staked"
            | "minted"
            | "burned"
    ) || low.starts_with("total_")
        || low.starts_with("reward")
        || low.ends_with("_balance")
        || low.ends_with("_amount")
        || low.ends_with("_supply")
        || low.ends_with("_shares")
        || low.ends_with("_lamports")
        || low.ends_with("_fee")
        || low.ends_with("_fees")
}

fn is_seed_param_name(name: &str) -> bool {
    let low = name.to_lowercase();
    low.contains("bump")
        || low.contains("nonce")
        || low.contains("seed")
        || low.contains("index")
        || low.ends_with("_id")
        || low == "id"
}

fn is_scoping_ident(ident: &str) -> bool {
    let low = ident.to_lowercase();
    low.contains("authority")
        || low.contains("owner")
        || low.contains("user")
        || low.contains("destination")
        || low.contains("recipient")
        || low.contains("beneficiary")
        || low.contains("payer")
        || low.contains("signer")
        || low.contains("sender")
        || low.contains("holder")
        || low.contains("depositor")
        || low.contains("borrower")
        || low.contains("lender")
        || low.contains("staker")
        || low == "key"
        || low.contains("pubkey")
}

fn unwrap_signer_wrapper(ty: &str) -> &str {
    let mut cur = ty.trim();
    loop {
        let inner = if let Some(rest) = strip_generic_wrapper(cur, "Option") {
            Some(rest)
        } else {
            strip_generic_wrapper(cur, "Box")
        };
        if let Some(next) = inner {
            cur = next.trim();
        } else {
            break;
        }
    }
    cur
}

fn strip_generic_wrapper<'a>(ty: &'a str, wrapper: &str) -> Option<&'a str> {
    let target = format!("{}<", wrapper);
    let idx = if ty.starts_with(&target) {
        Some(0)
    } else {
        ty.find(&format!("::{}<", wrapper)).map(|i| i + 2)
    };
    if let Some(start) = idx {
        let prefix = &ty[..start];
        if prefix.is_empty()
            || prefix
                .chars()
                .all(|c| c.is_alphanumeric() || c == '_' || c == ':')
        {
            if ty.ends_with('>') {
                let open = start + wrapper.len() + 1;
                if open < ty.len() - 1 {
                    return Some(&ty[open..ty.len() - 1]);
                }
            }
        }
    }
    None
}

pub fn is_signer_type(ty: &str) -> bool {
    let cur = unwrap_signer_wrapper(ty);
    if !cur.ends_with('>') {
        return false;
    }
    let open = match cur.find('<') {
        Some(i) => i,
        None => return false,
    };
    let head = &cur[..open];
    let inner = &cur[open + 1..cur.len() - 1];
    if inner.contains('<') || inner.contains('>') {
        return false;
    }
    let last_seg = head.rsplit("::").next().unwrap_or(head).trim();
    last_seg == "Signer"
}

pub fn is_signer_enforced(attrs: &[ParsedAccountAttr], ty: &str) -> bool {
    if is_signer_type(ty) {
        return true;
    }
    attrs
        .iter()
        .any(|a| a.flags.iter().any(|f| f == "signer"))
}

pub fn has_constraint(attrs: &[ParsedAccountAttr], keys: &[&str]) -> bool {
    for a in attrs {
        for f in &a.flags {
            if keys.iter().any(|k| f == k) {
                return true;
            }
        }
        for k in a.kv.keys() {
            if keys.iter().any(|w| k == w) {
                return true;
            }
        }
    }
    false
}

fn is_raw_unchecked_type(ty: &str) -> bool {
    ty.contains("AccountInfo") || ty.contains("UncheckedAccount")
}

fn is_untyped_field(f: &ParsedField) -> bool {
    is_raw_unchecked_type(&f.ty) && !has_constraint(&f.attrs, &["address"])
}

fn is_typed_program_field(f: &ParsedField) -> bool {
    f.ty.contains("Program<")
        || f.ty.contains("Interface<")
        || has_constraint(&f.attrs, &["address"])
}

fn is_validated_t2022_type(ty: &str) -> bool {
    (ty.contains("Program<") && ty.contains("Token2022"))
        || (ty.contains("Interface<") && ty.contains("TokenInterface"))
}

fn is_validated_t2022_field(f: &ParsedField) -> bool {
    if is_validated_t2022_type(&f.ty) {
        return true;
    }
    for a in &f.attrs {
        for k in ["address", "constraint"] {
            if let Some(v) = a.kv.get(k) {
                if v.contains("spl_token_2022::ID") || v.contains("token_2022::ID") {
                    return true;
                }
            }
        }
    }
    false
}

fn is_anchor_account_type(ty: &str) -> bool {
    if let Some(idx) = ty.find("Account<") {
        let prev_ok = idx == 0 || !ty.as_bytes()[idx - 1].is_ascii_alphabetic();
        if !prev_ok {
            return false;
        }
        return !ty.contains("TokenAccount")
            && !ty.contains("Mint")
            && !ty.contains("AssociatedTokenAccount");
    }
    false
}

fn mask_seed_literals(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '"' {
            out.push(' ');
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    out.push(' ');
                    out.push(' ');
                    i += 2;
                    continue;
                }
                out.push(if chars[i] == '\n' { '\n' } else { ' ' });
                i += 1;
            }
            if i < chars.len() {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn is_ident_char(ch: u8) -> bool {
    ch.is_ascii_alphanumeric() || ch == b'_'
}

fn is_ident_start(ch: u8) -> bool {
    ch.is_ascii_alphabetic() || ch == b'_'
}

fn is_non_key_meta_name(name: &str) -> bool {
    matches!(
        name,
        "owner"
            | "lamports"
            | "is_signer"
            | "is_writable"
            | "executable"
            | "rent_epoch"
            | "data"
            | "data_len"
            | "data_is_empty"
    )
}

fn is_const_seed_ident(name: &str, rest: &str, field_names: &HashSet<&str>) -> bool {
    if field_names.contains(name) {
        return false;
    }
    if name
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && name.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
    {
        return true;
    }
    let trimmed = rest.trim_start();
    if matches!(name, "crate" | "self" | "super") && trimmed.starts_with("::") {
        return true;
    }
    if name.bytes().next().is_some_and(|b| b.is_ascii_uppercase()) && trimmed.starts_with("::") {
        return true;
    }
    false
}

fn first_dotted_member(tail: &str) -> Option<&str> {
    let trimmed = tail.trim_start();
    let after_dot = trimmed.strip_prefix('.')?.trim_start();
    let bytes = after_dot.as_bytes();
    if bytes.is_empty() || !is_ident_start(bytes[0]) {
        return None;
    }
    let mut end = 1;
    while end < bytes.len() && is_ident_char(bytes[end]) {
        end += 1;
    }
    Some(&after_dot[..end])
}

fn path_root_at(code: &[u8], dot_idx: usize) -> usize {
    let mut j = dot_idx;
    loop {
        let mut k = j as isize - 1;
        while k >= 0 && code[k as usize].is_ascii_whitespace() {
            k -= 1;
        }
        if k < 0 {
            return 0;
        }
        if code[k as usize] == b')' {
            let mut depth = 1i32;
            k -= 1;
            while k >= 0 && depth > 0 {
                if code[k as usize] == b')' {
                    depth += 1;
                } else if code[k as usize] == b'(' {
                    depth -= 1;
                }
                k -= 1;
            }
            while k >= 0 && code[k as usize].is_ascii_whitespace() {
                k -= 1;
            }
            while k >= 0 && is_ident_char(code[k as usize]) {
                k -= 1;
            }
            let mut t = k;
            while t >= 0 && code[t as usize].is_ascii_whitespace() {
                t -= 1;
            }
            if t >= 0 && code[t as usize] == b'.' {
                j = t as usize;
                continue;
            }
            return (k + 1) as usize;
        }
        while k >= 0 && is_ident_char(code[k as usize]) {
            k -= 1;
        }
        let mut t = k;
        while t >= 0 && code[t as usize].is_ascii_whitespace() {
            t -= 1;
        }
        if t >= 0 && code[t as usize] == b'.' {
            j = t as usize;
            continue;
        }
        return (k + 1) as usize;
    }
}

fn seed_pubkey_roots(seeds_raw: &str, field_names: &HashSet<&str>) -> Vec<String> {
    let code = mask_seed_literals(seeds_raw);
    let bytes = code.as_bytes();
    let mut consumed = vec![false; bytes.len()];
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'.' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let rest = &code[j..];
        let method = [
            "key",
            "as_ref",
            "as_bytes",
            "as_slice",
            "to_bytes",
            "to_le_bytes",
            "to_be_bytes",
        ]
            .iter()
            .find(|name| rest.starts_with(*name))
            .copied();
        let Some(method) = method else {
            i += 1;
            continue;
        };
        let after = j + method.len();
        if after < bytes.len() && is_ident_char(bytes[after]) {
            i += 1;
            continue;
        }
        let mut k = after;
        while k < bytes.len() && bytes[k].is_ascii_whitespace() {
            k += 1;
        }
        if k >= bytes.len() || bytes[k] != b'(' {
            i += 1;
            continue;
        }
        let start = path_root_at(bytes, i);
        if start < bytes.len() && is_ident_start(bytes[start]) {
            let mut end_ident = start;
            while end_ident < bytes.len() && is_ident_char(bytes[end_ident]) {
                end_ident += 1;
            }
            let name = &code[start..end_ident];
            let byte_prefix = name == "b" && end_ident < bytes.len() && bytes[end_ident] == b' ';
            if !byte_prefix {
                let tail = &code[end_ident..k.min(bytes.len())];
                if first_dotted_member(tail).is_some_and(is_non_key_meta_name) {
                    if seen.insert("__non_key_meta__".to_string()) {
                        roots.push("__non_key_meta__".to_string());
                    }
                } else if !is_const_seed_ident(name, &code[end_ident..], field_names)
                    && seen.insert(name.to_string())
                {
                    roots.push(name.to_string());
                }
            }
            let consume_to = (k + 1).min(bytes.len());
            for slot in consumed.iter_mut().take(consume_to).skip(start) {
                *slot = true;
            }
        }
        i = k + 1;
    }
    i = 0;
    while i < bytes.len() {
        if consumed[i] || !is_ident_start(bytes[i]) {
            i += 1;
            continue;
        }
        if i > 0 && (is_ident_char(bytes[i - 1]) || bytes[i - 1] == b'.') {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_ident_char(bytes[i]) {
            i += 1;
        }
        let name = &code[start..i];
        let byte_prefix = name == "b" && i < bytes.len() && bytes[i] == b' ';
        if !byte_prefix && !is_const_seed_ident(name, &code[i..], field_names) {
            if first_dotted_member(&code[i..]).is_some_and(is_non_key_meta_name) {
                if seen.insert("__non_key_meta__".to_string()) {
                    roots.push("__non_key_meta__".to_string());
                }
            } else if seen.insert(name.to_string()) {
                roots.push(name.to_string());
            }
        }
    }
    roots
}

fn constraint_node_binds_linked(
    node: &crate::parser::ConstraintNode,
    linked: &HashSet<String>,
    signer_names: &HashSet<&str>,
) -> bool {
    use crate::parser::ConstraintNode;
    match node {
        ConstraintNode::And(children) => children
            .iter()
            .any(|c| constraint_node_binds_linked(c, linked, signer_names)),
        ConstraintNode::Or(children) => {
            !children.is_empty()
                && children
                    .iter()
                    .all(|c| constraint_node_binds_linked(c, linked, signer_names))
        }
        ConstraintNode::KeyPairs(pairs) => pairs
            .iter()
            .any(|(r1, r2)| linked.contains(r1) && signer_names.contains(r2.as_str())),
        ConstraintNode::Empty => false,
    }
}

fn field_by_name<'a>(st: &'a ParsedAccountsStruct, name: &str) -> Option<&'a ParsedField> {
    st.fields.iter().find(|f| f.name == name)
}

fn signer_name_set(st: &ParsedAccountsStruct) -> HashSet<&str> {
    st.fields
        .iter()
        .filter(|f| is_signer_enforced(&f.attrs, &f.ty))
        .map(|f| f.name.as_str())
        .collect()
}

fn own_seeds_bind(st: &ParsedAccountsStruct, field_name: &str, visiting: &HashSet<String>) -> bool {
    let Some(field) = field_by_name(st, field_name) else {
        return false;
    };
    let raws: Vec<&str> = field
        .attrs
        .iter()
        .filter_map(|a| a.kv.get("seeds").map(String::as_str))
        .filter(|raw| !raw.is_empty())
        .collect();
    if raws.is_empty() {
        return false;
    }
    let signers = signer_name_set(st);
    let field_names: HashSet<&str> = st.fields.iter().map(|f| f.name.as_str()).collect();
    for raw in raws {
        let roots = seed_pubkey_roots(raw, &field_names);
        if roots.is_empty() {
            return true;
        }
        let others: Vec<&str> = roots
            .iter()
            .map(String::as_str)
            .filter(|r| *r != field_name)
            .collect();
        if others.is_empty() {
            continue;
        }
        let all_bound = others.iter().all(|root| {
            if signers.contains(root) {
                return true;
            }
            if visiting.contains(*root) || field_by_name(st, root).is_none() {
                return false;
            }
            is_bound_to_signer_inner(st, root, visiting)
        });
        if all_bound {
            return true;
        }
    }
    false
}

fn is_bound_to_signer(st: &ParsedAccountsStruct, target_name: &str) -> bool {
    is_bound_to_signer_inner(st, target_name, &HashSet::new())
}

fn is_bound_to_signer_inner(
    st: &ParsedAccountsStruct,
    target_name: &str,
    visiting: &HashSet<String>,
) -> bool {
    if visiting.contains(target_name) {
        return false;
    }
    let mut cur_visiting = visiting.clone();
    cur_visiting.insert(target_name.to_string());
    // Own seeds are skipped by the sibling scan (`continue` when names match).
    if own_seeds_bind(st, target_name, &cur_visiting) {
        return true;
    }
    let signer_names = signer_name_set(st);
    if signer_names.is_empty() {
        return false;
    }

    let mut linked: HashSet<String> = HashSet::new();
    linked.insert(target_name.to_string());
    let mut changed = true;
    while changed {
        changed = false;
        for sf in &st.fields {
            let sname = &sf.name;
            for a in &sf.attrs {
                for addr_ref in &a.address_refs {
                    let addr_root = &addr_ref.root;
                    if signer_names.contains(addr_root.as_str()) {
                        let root_is_typed_account = field_by_name(st, addr_root)
                            .is_some_and(|rf| is_anchor_account_type(&rf.ty));
                        if !addr_ref.is_key_expr && !root_is_typed_account {
                            continue;
                        }
                    }
                    if linked.contains(sname) && signer_names.contains(addr_root.as_str()) {
                        return true;
                    }
                    if linked.contains(sname)
                        && !signer_names.contains(addr_root.as_str())
                        && addr_root != sname
                        && is_bound_to_signer_inner(st, addr_root, &cur_visiting)
                    {
                        return true;
                    }
                    if !linked.contains(sname) && linked.contains(addr_root) {
                        linked.insert(sname.clone());
                        changed = true;
                    }
                }
                if !is_untyped_field(sf) {
                    for ho_raw in &a.has_ones {
                        let ho_ident = ho_raw.trim();
                        if !ho_ident.is_empty()
                            && ho_ident.chars().all(|c| c.is_alphanumeric() || c == '_')
                        {
                            if linked.contains(sname) && signer_names.contains(ho_ident) {
                                return true;
                            }
                            // Do not follow has_one into a non-signer Account.
                            // address roots still recurse so hub.treasury can bind.
                            if !linked.contains(sname) && linked.contains(ho_ident) {
                                linked.insert(sname.clone());
                                changed = true;
                            }
                        }
                    }
                }
                for node in &a.constraint_nodes {
                    if constraint_node_binds_linked(node, &linked, &signer_names) {
                        return true;
                    }
                }
                // Only an enforced signer's key proves ownership. Other fields
                // (e.g. is_signer) can be equal without identifying that signer.
                for (r1, r2) in &a.key_bindings {
                    if linked.contains(r1) && signer_names.contains(r2.as_str()) {
                        return true;
                    }
                    if !linked.contains(sname)
                        && ((r1 == sname && linked.contains(r2))
                            || (r2 == sname && linked.contains(r1)))
                    {
                        linked.insert(sname.clone());
                        changed = true;
                    }
                }
            }
        }
    }

    for sf in &st.fields {
        // Ancestors already on this proof cannot vouch for a seed pubkey.
        if cur_visiting.contains(&sf.name) {
            continue;
        }
        if !has_constraint(&sf.attrs, &["bump"]) {
            continue;
        }
        for a in &sf.attrs {
            if let Some(seed_idents) = a.kv_expr_idents.get("seeds") {
                let binds_target = seed_idents.iter().any(|id| linked.contains(id));
                let binds_signer = seed_idents
                    .iter()
                    .any(|id| signer_names.contains(id.as_str()));
                if binds_target && binds_signer {
                    return true;
                }
            }
        }
    }

    false
}

fn is_pda_lookup_key_only(st: &ParsedAccountsStruct, field: &ParsedField) -> bool {
    if has_constraint(&field.attrs, &["mut"]) {
        return false;
    }
    let has_other_signer = st
        .fields
        .iter()
        .any(|sf| sf.name != field.name && is_signer_enforced(&sf.attrs, &sf.ty));
    if !has_other_signer {
        return false;
    }
    for sf in &st.fields {
        if sf.name == field.name {
            continue;
        }
        if !has_constraint(&sf.attrs, &["bump"]) {
            continue;
        }
        for a in &sf.attrs {
            if let Some(seed_idents) = a.kv_expr_idents.get("seeds") {
                if seed_idents.iter().any(|id| id == &field.name) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_pure_close_destination(st: &ParsedAccountsStruct, field: &ParsedField) -> bool {
    if is_auth_field_name(&field.name)
        || is_program_field_name(&field.name)
        || sysvar_canonical_name(&field.name).is_some()
    {
        return false;
    }
    for sf in &st.fields {
        if sf.name == field.name {
            continue;
        }
        for a in &sf.attrs {
            if let Some(close_target) = a.kv.get("close") {
                if close_target.trim() == field.name {
                    return true;
                }
            }
        }
    }
    false
}

fn is_typed_raw_invoke(
    func: &ParsedFunction,
    ix_var: &Option<String>,
    inv_line: usize,
    ctx_fields: &HashMap<String, ParsedField>,
) -> bool {
    let var = match ix_var {
        Some(v) => v,
        None => return false,
    };
    let bindings = match func.let_bindings.get(var) {
        Some(b) => b,
        None => return false,
    };
    let latest = match bindings.iter().filter(|b| b.line <= inv_line).last() {
        Some(b) => b,
        None => return false,
    };
    if let Some(mut_lines) = func.mutated_program_id_vars.get(var) {
        if mut_lines
            .iter()
            .any(|&ml| ml >= latest.line && ml <= inv_line)
        {
            return false;
        }
    }
    if latest.is_system_instruction {
        return true;
    }
    if let Some(ref pf) = latest.spl_token_first_arg_ctx_field {
        if let Some(f) = ctx_fields.get(pf) {
            if is_typed_program_field(f) {
                return true;
            }
        }
    }
    false
}

fn raw_line(lines: &[String], idx1: usize) -> String {
    if idx1 >= 1 && idx1 <= lines.len() {
        lines[idx1 - 1].trim().to_string()
    } else {
        String::new()
    }
}

fn make_unified_diff(file: &str, line: usize, old_line: &str, new_lines: &[String]) -> String {
    make_span_diff(file, line, &[old_line.to_string()], new_lines)
}

fn make_span_diff(file: &str, start: usize, old_lines: &[String], new_lines: &[String]) -> String {
    let mut out = format!(
        "--- a/{file}\n+++ b/{file}\n@@ -{start},{} +{start},{} @@\n",
        old_lines.len(),
        new_lines.len()
    );
    for old in old_lines {
        out.push('-');
        out.push_str(old);
        out.push('\n');
    }
    for new in new_lines {
        out.push('+');
        out.push_str(new);
        out.push('\n');
    }
    out
}

fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth: i32 = 0;
    let mut in_str = false;
    let mut escaped = false;
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn merge_inline_account_attr(
    snippet: &str,
    addition: &str,
    replace_token: Option<(&str, &str)>,
) -> Option<String> {
    let marker = "#[account(";
    let start = snippet.find(marker)?;
    let open_paren = start + marker.len() - 1;
    let close_paren = find_matching_paren(snippet, open_paren)?;
    let inner = &snippet[open_paren + 1..close_paren];
    let updated_inner = if let Some((from_tok, to_tok)) = replace_token {
        if inner.contains(from_tok) {
            inner.replacen(from_tok, to_tok, 1)
        } else if !addition.is_empty() {
            let trimmed = inner.trim().trim_end_matches(',').trim();
            if trimmed.is_empty() {
                addition.to_string()
            } else {
                format!("{trimmed}, {addition}")
            }
        } else {
            inner.to_string()
        }
    } else {
        let trimmed = inner.trim().trim_end_matches(',').trim();
        if trimmed.is_empty() {
            addition.to_string()
        } else {
            format!("{trimmed}, {addition}")
        }
    };
    Some(format!(
        "{}{}{}",
        &snippet[..open_paren + 1],
        updated_inner,
        &snippet[close_paren..]
    ))
}

fn replace_unchecked_field_type(snippet: &str, field_name: &str, new_ty: &str) -> String {
    if snippet.contains("UncheckedAccount<'info>") {
        return snippet.replacen("UncheckedAccount<'info>", new_ty, 1);
    }
    if snippet.contains("AccountInfo<'info>") {
        return snippet.replacen("AccountInfo<'info>", new_ty, 1);
    }
    if snippet.contains("UncheckedAccount") {
        return snippet.replacen("UncheckedAccount", new_ty, 1);
    }
    if snippet.contains("AccountInfo") {
        return snippet.replacen("AccountInfo", new_ty, 1);
    }
    let indent: String = snippet.chars().take_while(|c| c.is_whitespace()).collect();
    let pad = if indent.is_empty() { "    " } else { &indent };
    format!("{pad}pub {field_name}: {new_ty},")
}

fn rewrite_init_if_needed_single_line(line: &str) -> Option<String> {
    let marker = "#[account(";
    let start = line.find(marker)?;
    let open_paren = start + marker.len() - 1;
    let close_paren = find_matching_paren(line, open_paren)?;
    let inner = &line[open_paren + 1..close_paren];
    if !inner.contains("init_if_needed") {
        return None;
    }
    let mut kept: Vec<String> = Vec::new();
    for part in split_top_level(inner) {
        let trimmed = part.trim();
        if trimmed.is_empty() || trimmed == "mut" {
            continue;
        }
        if trimmed == "init_if_needed" {
            kept.push("init".to_string());
        } else {
            kept.push(trimmed.to_string());
        }
    }
    Some(format!(
        "{}{}{}",
        &line[..open_paren + 1],
        kept.join(", "),
        &line[close_paren..]
    ))
}

fn build_sol012b_fix_preview(
    fname_file: &str,
    pf_lines: &[String],
    f: &ParsedField,
    snippet: &str,
) -> String {
    if let Some(rewritten) = rewrite_init_if_needed_single_line(snippet) {
        return make_unified_diff(fname_file, f.line, snippet, &[rewritten]);
    }
    let start_ln = f.attr_start_line.max(1);
    let end_ln = f.line.min(pf_lines.len());
    if start_ln > end_ln {
        return String::new();
    }
    if let Some((attr_line, old_attr)) = (start_ln..=end_ln).find_map(|ln| {
        let raw = pf_lines.get(ln - 1)?;
        rewrite_init_if_needed_single_line(raw).map(|rewritten| (ln, (raw.clone(), rewritten)))
    }) {
        return make_unified_diff(fname_file, attr_line, &old_attr.0, &[old_attr.1]);
    }
    let span_end = f.line.saturating_sub(1).min(pf_lines.len());
    if start_ln <= span_end {
        let old_lines: Vec<String> = pf_lines[start_ln - 1..span_end].to_vec();
        if old_lines.iter().any(|l| l.contains("init_if_needed")) {
            let new_lines: Vec<String> = old_lines
                .iter()
                .filter(|l| l.trim().trim_end_matches(',').trim() != "mut")
                .map(|l| l.replacen("init_if_needed", "init", 1))
                .collect();
            if new_lines != old_lines {
                return make_span_diff(fname_file, start_ln, &old_lines, &new_lines);
            }
        }
    }
    String::new()
}

fn make_attr_fix_lines(
    snippet: &str,
    inline_addition: &str,
    standalone_attr: &str,
    replace_token: Option<(&str, &str)>,
) -> Vec<String> {
    if let Some(merged) = merge_inline_account_attr(snippet, inline_addition, replace_token) {
        vec![merged]
    } else {
        vec![standalone_attr.to_string(), snippet.to_string()]
    }
}

fn checked_method(op: &str) -> &'static str {
    match op {
        "+" | "+=" => "checked_add",
        "-" | "-=" => "checked_sub",
        "*" | "*=" => "checked_mul",
        "/" | "/=" => "checked_div",
        _ => unreachable!("parser only records arithmetic operators"),
    }
}

fn suggest_checked_arith_line(raw: &str, op: &str) -> String {
    let method = checked_method(op);
    // Scope rewrite to the enclosing statement bounded by `{`, `}`, `;` so compact lines stay valid Rust
    if let Some(op_idx) = raw.find(op) {
        let stmt_start = raw[..op_idx]
            .rfind(|c| matches!(c, '{' | '}' | ';'))
            .map(|p| p + 1)
            .unwrap_or(0);
        let stmt_end = raw[op_idx + op.len()..]
            .find(|c| matches!(c, ';' | '}'))
            .map(|p| op_idx + op.len() + p)
            .unwrap_or(raw.len());

        let prefix = &raw[..stmt_start];
        let stmt_raw = &raw[stmt_start..stmt_end];
        let suffix = &raw[stmt_end..];
        let lead_ws_len = stmt_raw.len() - stmt_raw.trim_start().len();
        let lead_ws = &stmt_raw[..lead_ws_len];
        let stmt = stmt_raw.trim();
        let tail = suffix.strip_prefix(';').unwrap_or(suffix);

        if op.ends_with('=') {
            if let Some(rel_idx) = stmt.find(op) {
                let lhs = stmt[..rel_idx].trim();
                let rhs = stmt[rel_idx + op.len()..].trim();
                if !lhs.is_empty() && !rhs.is_empty() {
                    let value = lhs.strip_prefix("**")
                        .and_then(|s| s.strip_suffix(".lamports.borrow_mut()"))
                        .map(|account| format!("{account}.lamports()"))
                        .unwrap_or_else(|| lhs.to_string());
                    return format!(
                        "{prefix}{lead_ws}{lhs} = {value}.{method}({rhs}).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;{tail}"
                    );
                }
            }
        } else {
            let bytes = stmt.as_bytes();
            let mut eq_pos = None;
            for i in 0..bytes.len() {
                if bytes[i] == b'=' {
                    let prev = if i > 0 { bytes[i - 1] } else { 0 };
                    let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                    if !matches!(prev, b'=' | b'!' | b'<' | b'>') && next != b'=' {
                        eq_pos = Some(i);
                        break;
                    }
                }
            }
            if let Some(eq_idx) = eq_pos {
                let target = stmt[..eq_idx].trim();
                let rhs_all = stmt[eq_idx + 1..].trim();
                if let Some(op_pos) = rhs_all.find(op) {
                    let a = rhs_all[..op_pos].trim();
                    let b = rhs_all[op_pos + op.len()..].trim();
                    if !target.is_empty() && !a.is_empty() && !b.is_empty() {
                        return format!(
                            "{prefix}{lead_ws}{target} = {a}.{method}({b}).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;{tail}"
                        );
                    }
                }
            }
        }
    }
    format!("// Replace `{op}` with `.{method}(...).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?`")
}

fn build_account_graph(parsed_files: &[ParsedFile]) -> AccountGraph {
    let mut structs = Vec::new();
    let mut edges = Vec::new();
    let mut instructions = Vec::new();

    for pf in parsed_files {
        for st in &pf.accounts_structs {
            let mut field_nodes = Vec::new();
            for f in &st.fields {
                let mut constraints = Vec::new();
                for a in &f.attrs {
                    for fl in &a.flags {
                        constraints.push(fl.clone());
                    }
                    for (k, v) in &a.kv {
                        constraints.push(format!("{} = {}", k, v));
                        if matches!(k.as_str(), "has_one" | "close" | "payer" | "address") {
                            edges.push(ConstraintEdge {
                                from_struct: st.name.clone(),
                                from_field: f.name.clone(),
                                kind: k.clone(),
                                to_target: v.clone(),
                            });
                        } else if k == "seeds" {
                            if let Some(ids) = a.kv_expr_idents.get("seeds") {
                                for id in ids {
                                    if st.fields.iter().any(|sf| sf.name == *id) {
                                        edges.push(ConstraintEdge {
                                            from_struct: st.name.clone(),
                                            from_field: f.name.clone(),
                                            kind: "seed_ref".into(),
                                            to_target: id.clone(),
                                        });
                                    }
                                }
                            }
                        }
                    }
                    for (r1, r2) in &a.equality_pairs {
                        edges.push(ConstraintEdge {
                            from_struct: st.name.clone(),
                            from_field: r1.clone(),
                            kind: "eq_constraint".into(),
                            to_target: r2.clone(),
                        });
                    }
                    for (r1, r2) in &a.inequality_pairs {
                        edges.push(ConstraintEdge {
                            from_struct: st.name.clone(),
                            from_field: r1.clone(),
                            kind: "neq_guard".into(),
                            to_target: r2.clone(),
                        });
                    }
                }
                field_nodes.push(AccountFieldNode {
                    name: f.name.clone(),
                    ty: f.ty.clone(),
                    line: f.line,
                    is_mut: has_constraint(&f.attrs, &["mut"]),
                    is_signer: is_signer_enforced(&f.attrs, &f.ty),
                    is_unchecked: is_raw_unchecked_type(&f.ty),
                    has_check_comment: f.has_check_comment,
                    constraints,
                });
            }
            structs.push(AccountStructNode {
                name: st.name.clone(),
                file: st.file.clone(),
                line: st.line,
                fields: field_nodes,
            });
        }

        for func in &pf.functions {
            if func.is_program_instruction || func.context_struct.is_some() {
                instructions.push(InstructionNode {
                    name: func.name.clone(),
                    file: func.file.clone(),
                    start_line: func.start_line,
                    end_line: func.end_line,
                    context_struct: func.context_struct.clone(),
                    is_program_instruction: func.is_program_instruction,
                    cpi_calls: func.cpi_call_names.clone(),
                });
            }
        }
    }

    AccountGraph {
        structs,
        instructions,
        edges,
    }
}

pub fn analyze_files(files: &[(String, String)]) -> AuditReport {
    analyze_files_with(files, &HashSet::new())
}

pub fn analyze_files_with(files: &[(String, String)], suppress_sol003: &HashSet<String>) -> AuditReport {
    if files.is_empty() {
        let mut counts = BTreeMap::new();
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"] {
            counts.insert(sev.to_string(), 0);
        }
        return AuditReport {
            engine: "solguard-ast-rust-syn-2.0".into(),
            engine_version: env!("CARGO_PKG_VERSION").into(),
            filename: "<empty>".into(),
            files_scanned: Vec::new(),
            lines_scanned: 0,
            security_score: None,
            grade: "REVIEW".into(),
            counts,
            total_findings: 0,
            findings: Vec::new(),
            parse_warnings: Vec::new(),
            account_graph: AccountGraph {
                structs: Vec::new(),
                instructions: Vec::new(),
                edges: Vec::new(),
            },
            release_overflow_checks: false,
            sol003_suppressed: 0,
            sol003_suppressed_locations: Vec::new(),
        };
    }

    let mut parsed_files: Vec<ParsedFile> = Vec::with_capacity(files.len());
    let mut parse_warnings: Vec<String> = Vec::new();
    let mut total_lines = 0usize;
    let mut lines_by_file: HashMap<String, Vec<String>> = HashMap::new();

    for (filename, source) in files {
        let pf = parse_rust_source(source, filename);
        total_lines = total_lines.saturating_add(pf.lines.len());
        lines_by_file.insert(filename.clone(), pf.lines.clone());
        if let Some(ref w) = pf.parse_warning {
            parse_warnings.push(w.clone());
        }
        parsed_files.push(pf);
    }

    // Build cross-file indices
    let mut structs_by_name: HashMap<String, HashMap<String, ParsedField>> = HashMap::new();
    let mut full_structs_by_name: HashMap<String, ParsedAccountsStruct> = HashMap::new();
    let mut state_structs_by_name: HashMap<String, ParsedStateStruct> = HashMap::new();
    let mut funcs_by_struct: HashMap<String, Vec<ParsedFunction>> = HashMap::new();
    let mut project_has_force_defund = false;

    for pf in &parsed_files {
        for st in &pf.accounts_structs {
            let mut fmap = HashMap::new();
            for f in &st.fields {
                fmap.insert(f.name.clone(), f.clone());
            }
            structs_by_name.insert(st.name.clone(), fmap);
            full_structs_by_name.insert(st.name.clone(), st.clone());
        }
        for sst in &pf.state_structs {
            state_structs_by_name.insert(sst.name.clone(), sst.clone());
        }
        for func in &pf.functions {
            if func.has_closed_discriminator_check {
                project_has_force_defund = true;
            }
            if let Some(ref cs) = func.context_struct {
                funcs_by_struct
                    .entry(cs.clone())
                    .or_default()
                    .push(func.clone());
            }
        }
    }

    // Track PDA seeds across entire project for SOL-010 collision check
    // norm_seeds -> Vec<(struct_name, line, field_name, inner_ty, is_scoped, filename)>
    let mut seen_seeds: BTreeMap<String, Vec<(String, usize, String, String, bool, String)>> =
        BTreeMap::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut sol003_suppressed_locations = Vec::new();

    for pf in &parsed_files {
        let fname_file = &pf.filename;
        let local_has_anchor_close = pf.accounts_structs.iter().any(|st| {
            st.fields
                .iter()
                .any(|f| has_constraint(&f.attrs, &["close"]))
        });
        let local_validated_t2022 = pf
            .accounts_structs
            .iter()
            .any(|st| st.fields.iter().any(is_validated_t2022_field));
        let local_has_legacy_token = pf.accounts_structs.iter().any(|st| {
            st.fields
                .iter()
                .any(|f| f.ty.contains("Program<") && f.ty.contains("Token"))
        });
        let local_has_untyped_token = pf.accounts_structs.iter().any(|st| {
            st.fields
                .iter()
                .any(|f| is_untyped_field(f) && f.name.to_lowercase().contains("token"))
        });

        // 1. Struct-field level checks (SOL-001, SOL-002, SOL-004A, SOL-007, SOL-010A, SOL-011, SOL-012B, SOL-013)
        for st in &pf.accounts_structs {
            let related_funcs = funcs_by_struct.get(&st.name);
            let related_body = related_funcs
                .map(|fns| {
                    fns.iter()
                        .map(|fnx| fnx.body_text.as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            let primary_ix = related_funcs
                .and_then(|v| v.first())
                .map(|f| f.name.clone());
            let typed_programs: HashSet<String> = st
                .fields
                .iter()
                .filter(|f| is_typed_program_field(f))
                .map(|f| f.name.clone())
                .collect();
            let mut cpi_peers: HashSet<String> = HashSet::new();
            let mut cpi_auths: HashSet<String> = HashSet::new();
            if let Some(fns) = related_funcs {
                for fnx in fns {
                    let info = pinned_validating_cpi(&fnx.body_text, &typed_programs);
                    cpi_peers.extend(info.peers);
                    cpi_auths.extend(info.authorities);
                }
            }
            let first_signer_name = st
                .fields
                .iter()
                .find(|f| is_signer_enforced(&f.attrs, &f.ty))
                .map(|f| f.name.clone())
                .unwrap_or_else(|| "authority".to_string());

            for f in &st.fields {
                let snippet = if !f.raw.is_empty() {
                    f.raw.clone()
                } else {
                    raw_line(&pf.lines, f.line)
                };

                let mut proofs = manual_proofs(&related_body, &f.name);
                if related_funcs.is_some_and(|fns| {
                    !fns.is_empty()
                        && fns.iter().all(|fnx| {
                            fnx.manual_guarded_accounts.contains(&f.name)
                                || fnx.manual_discriminant_accounts.contains(&f.name)
                        })
                }) {
                    proofs.insert("borsh_guard");
                }
                if cpi_peers.contains(&f.name) {
                    proofs.insert("cpi_peer");
                }
                if cpi_auths.contains(&f.name) {
                    proofs.insert("cpi_authority");
                }

                // SOL-001: Missing Signer Verification
                if is_auth_field_name(&f.name)
                    && is_raw_unchecked_type(&f.ty)
                    && !is_signer_enforced(&f.attrs, &f.ty)
                    && !is_pda_lookup_key_only(st, f)
                    && !sol001_proven(&proofs)
                {
                    let patched = snippet
                        .replace("UncheckedAccount<'info>", "Signer<'info>")
                        .replace("AccountInfo<'info>", "Signer<'info>");
                    let patched = if patched == snippet {
                        format!("    pub {}: Signer<'info>,", f.name)
                    } else {
                        patched
                    };
                    findings.push(Finding {
                        rule_id: "SOL-001".into(),
                        severity: Severity::Critical,
                        title: format!("Missing Signer Verification on `{}.{}`", st.name, f.name),
                        line: f.line,
                        col: f.col,
                        end_line: f.end_line,
                        file: fname_file.clone(),
                        snippet: snippet.clone(),
                        root_cause: format!(
                            "`{}` is declared as `{}` without `Signer<'info>` or `#[account(signer)]`. Any caller can pass an arbitrary public key without signing.",
                            f.name, f.ty
                        ),
                        fix: format!(
                            "Replace with `pub {}: Signer<'info>,` to enforce cryptographic Ed25519 signature validation.",
                            f.name
                        ),
                        fix_preview: make_unified_diff(fname_file, f.line, &snippet, &[patched]),
                        confidence: "HIGH".into(),
                        attack_path: AttackPath {
                            instruction: primary_ix.clone(),
                            accounts_struct: Some(st.name.clone()),
                            vulnerable_field: Some(f.name.clone()),
                            missing_constraint: "Signer<'info> or #[account(signer)]".into(),
                            exploit_steps: vec![
                                format!("Attacker invokes `{}` passing victim's pubkey as `{}` without signing.", primary_ix.as_deref().unwrap_or(&st.name), f.name),
                                format!("Anchor skips Ed25519 signature verification because `{}` has raw type `{}`.", f.name, f.ty),
                                "Instruction executes privileged action under spoofed authority.".into(),
                            ],
                            impact: "Complete privilege escalation / unauthorized fund drain.".into(),
                        },
                    });
                }

                // SOL-002: Missing Ownership / has_one Constraint on Mutable Account<'info, T>
                // Bare `init` still suppresses (it cannot rewrite an existing account).
                // `init_if_needed` (which implies mutability in Anchor even without `mut`),
                // `has_one`, `address`, and `seeds` bind only when `is_bound_to_signer`
                // accepts the expression. Constant seeds stay clean.
                let is_mut = has_constraint(&f.attrs, &["mut", "init_if_needed"]);
                if is_anchor_account_type(&f.ty)
                    && is_mut
                    && !has_constraint(&f.attrs, &["init"])
                    && !is_bound_to_signer(st, &f.name)
                {
                    // V2 AST precision check: if `close = ...` is set on a state struct that we KNOW has zero Pubkey fields (e.g. Data { data: u64 }), skip FP
                    let skip_publess_close = has_constraint(&f.attrs, &["close"])
                        && f.account_inner_ty
                            .as_ref()
                            .and_then(|inner| state_structs_by_name.get(inner))
                            .map(|sst| !sst.has_pubkey_field)
                            .unwrap_or(false);

                    if !skip_publess_close {
                        let addition = format!("has_one = {first_signer_name}");
                        // Replace the existing attribute, including its indentation. A new
                        // signer changes the instruction's account list, so never prefer it.
                        let signer = st.fields.iter().find(|field| field.name == first_signer_name);
                        let line = f.attr_start_line;
                        let old = &pf.lines[line - 1];
                        let mut fix_preview = String::new();
                        let mut confidence = "LOW";
                        let mut fix = "Review the state key and its signing account before binding ownership.".to_string();
                        let has_init_if_needed = has_constraint(&f.attrs, &["init_if_needed"]);
                        let already_has_one_signer = f.attrs.iter().any(|a| {
                            a.has_ones
                                .iter()
                                .any(|ho| ho.trim() == first_signer_name)
                        });
                        if has_init_if_needed {
                            fix = "Bind `init_if_needed` account with signer-scoped PDA `seeds = [..., <signer>.key().as_ref()], bump` or replace with `init`.".to_string();
                        } else if already_has_one_signer {
                            if let Some(field) = signer {
                                if is_raw_unchecked_type(&field.ty)
                                    && field.line >= 1
                                    && field.line <= pf.lines.len()
                                {
                                    let auth_line = field.line;
                                    let cur = &pf.lines[auth_line - 1];
                                    let promoted = replace_unchecked_field_type(
                                        cur,
                                        &field.name,
                                        "Signer<'info>",
                                    );
                                    if promoted != *cur {
                                        fix = format!("Change `{first_signer_name}` to `Signer<'info>` so existing `{addition}` enforces signature verification.");
                                        confidence = "MEDIUM";
                                        fix_preview = make_unified_diff(
                                            fname_file,
                                            auth_line,
                                            cur,
                                            &[promoted],
                                        );
                                    }
                                }
                            }
                        } else if let Some(binding) = merge_inline_account_attr(old, &addition, None)
                            .filter(|_| f.name != first_signer_name)
                        {
                            if let Some(field) = signer {
                                if is_signer_enforced(&field.attrs, &field.ty) {
                                    fix = format!("Add `{addition}` to the account constraints and require `{first_signer_name}` to sign.");
                                    confidence = "HIGH";
                                    fix_preview = make_unified_diff(fname_file, line, old, &[binding]);
                                } else if is_raw_unchecked_type(&field.ty) && field.line != line {
                                    let auth_line = field.line;
                                    let start = line.min(auth_line);
                                    let end = line.max(auth_line);
                                    if start >= 1 && end <= pf.lines.len() {
                                        let old_lines = pf.lines[start - 1..end].to_vec();
                                        let new_lines: Vec<String> = (start..=end)
                                            .map(|n| {
                                                let current = pf.lines[n - 1].clone();
                                                if n == line {
                                                    binding.clone()
                                                } else if n == auth_line {
                                                    replace_unchecked_field_type(
                                                        &current,
                                                        &field.name,
                                                        "Signer<'info>",
                                                    )
                                                } else {
                                                    current
                                                }
                                            })
                                            .collect();
                                        if new_lines != old_lines {
                                            fix = format!("Add `{addition}` and change `{first_signer_name}` to `Signer<'info>`.");
                                            confidence = "MEDIUM";
                                            fix_preview = make_span_diff(
                                                fname_file,
                                                start,
                                                &old_lines,
                                                &new_lines,
                                            );
                                        }
                                    }
                                } else {
                                    fix = format!("Add `{addition}` to the account constraints and require `{first_signer_name}` to sign.");
                                    confidence = "MEDIUM";
                                    fix_preview = make_unified_diff(fname_file, line, old, &[binding]);
                                }
                            } else if f.account_inner_ty.as_ref()
                                .and_then(|ty| state_structs_by_name.get(ty))
                                .is_some_and(|state| state.fields.iter().any(|(name, ty)| {
                                    name == "authority" && ty == "Pubkey"
                                }))
                            {
                                if let Some((life, _)) = f.ty.strip_prefix("Account<'")
                                    .and_then(|ty| ty.split_once(','))
                                {
                                    let indent = &old[..old.len() - old.trim_start().len()];
                                    let signer = format!("{indent}pub authority: Signer<'{life}>,");
                                    fix = format!("Add an authority signer and `{addition}`. Update clients to pass the new signer.");
                                    confidence = "MEDIUM";
                                    fix_preview = make_unified_diff(fname_file, line, old, &[signer, binding]);
                                }
                            }
                        }
                        findings.push(Finding {
                            rule_id: "SOL-002".into(),
                            severity: Severity::Critical,
                            title: format!(
                                "Missing Ownership / `has_one` Constraint on Mutable `{}.{}`",
                                st.name, f.name
                            ),
                            line: f.line,
                            col: f.col,
                            end_line: f.end_line,
                            file: fname_file.clone(),
                            snippet: snippet.clone(),
                            root_cause: format!(
                                "Mutable state account `{}` (`{}`) has no `has_one`, `seeds`, or `constraint` binding it to an authorized signer, enabling unauthorized state mutation or account substitution.",
                                f.name, f.ty
                            ),
                            fix,
                            fix_preview,
                            confidence: confidence.into(),
                            attack_path: AttackPath {
                                instruction: primary_ix.clone(),
                                accounts_struct: Some(st.name.clone()),
                                vulnerable_field: Some(f.name.clone()),
                                missing_constraint: addition,
                                exploit_steps: vec![
                                    format!("Attacker signs with their own keypair and substitutes any victim `{}` account into `{}`.", f.account_inner_ty.as_deref().unwrap_or("Account"), f.name),
                                    format!("Anchor verifies only type discriminator & mutability, not ownership by `{}`.", first_signer_name),
                                    format!("Instruction mutates or drains victim's `{}` state.", f.name),
                                ],
                                impact: "Cross-user account substitution and unauthorized state/fund takeover.".into(),
                            },
                        });
                    }
                }

                // SOL-004A: Untyped Program Account in Accounts struct
                if is_program_field_name(&f.name)
                    && is_raw_unchecked_type(&f.ty)
                    && !has_constraint(&f.attrs, &["address"])
                    && !proofs.contains("address")
                {
                    let patched = snippet
                        .replace("UncheckedAccount<'info>", "Program<'info, Token>")
                        .replace("AccountInfo<'info>", "Program<'info, Token>");
                    let patched = if patched == snippet {
                        format!("    pub {}: Program<'info, Token>,", f.name)
                    } else {
                        patched
                    };
                    findings.push(Finding {
                        rule_id: "SOL-004".into(),
                        severity: Severity::High,
                        title: format!(
                            "Arbitrary CPI Program Spoofing via Untyped `{}.{}`",
                            st.name, f.name
                        ),
                        line: f.line,
                        col: f.col,
                        end_line: f.end_line,
                        file: fname_file.clone(),
                        snippet: snippet.clone(),
                        root_cause: format!(
                            "`{}` uses `{}` instead of typed `Program<'info, Token>` (or `#[account(address = ...)]`). An attacker can supply a malicious program ID during CPI.",
                            f.name, f.ty
                        ),
                        fix: format!(
                            "Use typed `pub {}: Program<'info, Token>,` or constrain `#[account(address = expected_program::ID)]`.",
                            f.name
                        ),
                        fix_preview: make_unified_diff(fname_file, f.line, &snippet, &[patched]),
                        confidence: "HIGH".into(),
                        attack_path: AttackPath {
                            instruction: primary_ix.clone(),
                            accounts_struct: Some(st.name.clone()),
                            vulnerable_field: Some(f.name.clone()),
                            missing_constraint: "Program<'info, T> or #[account(address = ...)]".into(),
                            exploit_steps: vec![
                                format!("Attacker deploys a fake program and passes its ID as `{}`.", f.name),
                                "Target instruction performs CPI against the attacker-controlled program ID.".into(),
                                "Fake program succeeds without transferring tokens or forwards PDA signer privileges to drain accounts.".into(),
                            ],
                            impact: "Arbitrary CPI redirection / spoofed transfers / PDA signer hijack.".into(),
                        },
                    });
                }

                // SOL-013: Unverified Sysvar Account Spoofing
                if let Some(sv_kind) = sysvar_canonical_name(&f.name) {
                    if is_raw_unchecked_type(&f.ty) && !has_constraint(&f.attrs, &["address"]) {
                        let checked_in_fn = related_funcs
                            .map(|fns| fns.iter().any(|fnx| fnx.sysvar_checked_names.contains(sv_kind)))
                            .unwrap_or(false);
                        if !checked_in_fn {
                            let sv_type = match sv_kind {
                                "rent" => "Rent",
                                "clock" => "Clock",
                                "slot_hashes" => "SlotHashes",
                                "instructions" => "Instructions",
                                "stake_history" => "StakeHistory",
                                "epoch_schedule" => "EpochSchedule",
                                _ => "Rent",
                            };
                            let patched = replace_unchecked_field_type(
                                &snippet,
                                &f.name,
                                &format!("Sysvar<'info, {}>", sv_type),
                            );
                            findings.push(Finding {
                                rule_id: "SOL-013".into(),
                                severity: Severity::High,
                                title: format!(
                                    "Unverified Sysvar Account `{}.{}` (Sysvar Spoofing)",
                                    st.name, f.name
                                ),
                                line: f.line,
                                col: f.col,
                                end_line: f.end_line,
                                file: fname_file.clone(),
                                snippet: snippet.clone(),
                                root_cause: format!(
                                    "Sysvar `{}` is declared as raw `{}` without `Sysvar<'info, {}>`, `#[account(address = ...)]`, or runtime `sysvar::{}::check_id`. An attacker can pass a spoofed account containing forged {} data.",
                                    f.name, f.ty, sv_type, sv_kind, sv_kind
                                ),
                                fix: format!(
                                    "Replace with `pub {}: Sysvar<'info, {}>,` or add `#[account(address = anchor_lang::solana_program::sysvar::{}::ID)]`.",
                                    f.name, sv_type, sv_kind
                                ),
                                fix_preview: make_unified_diff(fname_file, f.line, &snippet, &[patched]),
                                confidence: "HIGH".into(),
                                attack_path: AttackPath {
                                    instruction: primary_ix.clone(),
                                    accounts_struct: Some(st.name.clone()),
                                    vulnerable_field: Some(f.name.clone()),
                                    missing_constraint: format!("Sysvar<'info, {}>", sv_type),
                                    exploit_steps: vec![
                                        format!("Attacker crafts a fake account with arbitrary forged {} bytes.", sv_kind),
                                        format!("Attacker passes the fake account as `{}` into `{}`.", f.name, primary_ix.as_deref().unwrap_or(&st.name)),
                                        "Program trusts spoofed sysvar values (e.g., forged timestamp/rent/instructions).".into(),
                                    ],
                                    impact: "Bypass of time locks, instruction introspection, or rent checks.".into(),
                                },
                            });
                        }
                    }
                }

                // SOL-007: UncheckedAccount / AccountInfo missing /// CHECK: safety comment
                if is_raw_unchecked_type(&f.ty)
                    && !f.has_check_comment
                    && !is_pure_close_destination(st, f)
                    && !sol007_proven(&proofs)
                {
                    let check_doc = format!(
                        "/// CHECK: Verify owner and key invariants for `{}` before use",
                        f.name
                    );
                    findings.push(Finding {
                        rule_id: "SOL-007".into(),
                        severity: Severity::Medium,
                        title: format!(
                            "Unchecked Account `{}.{}` Missing `/// CHECK:` Safety Invariant",
                            st.name, f.name
                        ),
                        line: f.line,
                        col: f.col,
                        end_line: f.end_line,
                        file: fname_file.clone(),
                        snippet: snippet.clone(),
                        root_cause: format!(
                            "`{}` bypasses Anchor owner and type validation without documenting or enforcing why the account is safe.",
                            f.ty
                        ),
                        fix: "Prefer strongly typed `Account<'info, T>`, `Signer<'info>`, or `Program<'info, P>`; otherwise document & verify owner/key invariants.".into(),
                        fix_preview: make_unified_diff(
                            fname_file,
                            f.line,
                            &snippet,
                            &[check_doc, snippet.clone()],
                        ),
                        confidence: "HIGH".into(),
                        attack_path: AttackPath {
                            instruction: primary_ix.clone(),
                            accounts_struct: Some(st.name.clone()),
                            vulnerable_field: Some(f.name.clone()),
                            missing_constraint: "Typed Account<'info, T> or /// CHECK: invariant".into(),
                            exploit_steps: vec![
                                format!("Attacker passes an arbitrary account owned by another program as `{}`.", f.name),
                                "Anchor skips discriminator and owner verification on raw AccountInfo/UncheckedAccount.".into(),
                                "Instruction may deserialize spoofed bytes (type cosplay / owner bypass).".into(),
                            ],
                            impact: "Account owner spoofing, type cosplay, or data substitution.".into(),
                        },
                    });
                }

                // SOL-010A: PDA seed missing canonical bump + cross-struct seed collision tracking
                for a in &f.attrs {
                    if let Some(seeds_raw) = a.kv.get("seeds") {
                        let norm: String = seeds_raw.chars().filter(|c| !c.is_whitespace()).collect();
                        if !has_constraint(&f.attrs, &["bump"]) {
                            let addition = format!("bump = {}.bump", f.name);
                            let new_attr = format!("#[account({}, {})]", a.raw, addition);
                            let fix_lines = make_attr_fix_lines(&snippet, &addition, &new_attr, None);
                            findings.push(Finding {
                                rule_id: "SOL-010".into(),
                                severity: Severity::High,
                                title: format!(
                                    "PDA Seed Missing Canonical `bump` Constraint on `{}.{}`",
                                    st.name, f.name
                                ),
                                line: f.line,
                                col: f.col,
                                end_line: f.end_line,
                                file: fname_file.clone(),
                                snippet: snippet.clone(),
                                root_cause: format!(
                                    "`seeds = {}` is declared without a `bump` constraint, allowing non-canonical PDA derivation and potential account collision/spoofing.",
                                    seeds_raw
                                ),
                                fix: format!(
                                    "Add `bump = {}.bump` (or `bump`) to the #[account(seeds = ..., bump = ...)] constraint and store the canonical bump.",
                                    f.name
                                ),
                                fix_preview: make_unified_diff(
                                    fname_file,
                                    f.line,
                                    &snippet,
                                    &fix_lines,
                                ),
                                confidence: "HIGH".into(),
                                attack_path: AttackPath {
                                    instruction: primary_ix.clone(),
                                    accounts_struct: Some(st.name.clone()),
                                    vulnerable_field: Some(f.name.clone()),
                                    missing_constraint: "bump / bump = account.bump".into(),
                                    exploit_steps: vec![
                                        format!("PDA `{}` defines `seeds = {}` without enforcing canonical bump verification.", f.name, seeds_raw),
                                        "Attacker supplies or derives a secondary non-canonical PDA for the same seeds.".into(),
                                        "State isolation breaks across duplicate PDAs.".into(),
                                    ],
                                    impact: "Shadow PDA creation, state bypass, or fund lock/drain.".into(),
                                },
                            });
                        }
                        let is_scoped = a
                            .kv_expr_idents
                            .get("seeds")
                            .map(|ids| ids.iter().any(|id| is_scoping_ident(id)))
                            .unwrap_or(false);
                        seen_seeds.entry(norm).or_default().push((
                            st.name.clone(),
                            f.line,
                            f.name.clone(),
                            f.account_inner_ty.clone().unwrap_or_else(|| f.ty.clone()),
                            is_scoped,
                            fname_file.clone(),
                        ));
                    }
                }

                // SOL-012B: Unsafe `init_if_needed` on custom state accounts without initialization guard
                if has_constraint(&f.attrs, &["init_if_needed"]) {
                    let is_token_inner = f
                        .account_inner_ty
                        .as_deref()
                        .and_then(|t| t.rsplit("::").next())
                        .is_some_and(|t| matches!(t, "TokenAccount" | "Mint"))
                        || f.ty
                            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .any(|tok| matches!(tok, "TokenAccount" | "Mint"));
                    let is_ata_or_token = f.attrs.iter().any(|a| {
                        a.kv.keys()
                            .any(|k| k.starts_with("associated_token::") || k.starts_with("token::"))
                    }) || is_token_inner;
                    if !is_ata_or_token {
                        let guarded = related_funcs
                            .map(|fns| !fns.is_empty() && fns.iter().all(|fnx| fnx.guarded_accounts.contains(&f.name)))
                            .unwrap_or(false);
                        if !guarded {
                            let fix_preview = build_sol012b_fix_preview(
                                fname_file,
                                &pf.lines,
                                f,
                                &snippet,
                            );
                            findings.push(Finding {
                                rule_id: "SOL-012".into(),
                                severity: Severity::Critical,
                                title: format!(
                                    "Re-Initialization Risk via `init_if_needed` on `{}.{}`",
                                    st.name, f.name
                                ),
                                line: f.line,
                                col: f.col,
                                end_line: f.end_line,
                                file: fname_file.clone(),
                                snippet: snippet.clone(),
                                root_cause: format!(
                                    "`{}` uses `#[account(init_if_needed, ...)]` without checking an `is_initialized` or discriminator guard in the instruction handler, allowing re-initialization attacks that overwrite existing state.",
                                    f.name
                                ),
                                fix: "Use strict `#[account(init, ...)]` or explicitly verify `require!(!account.is_initialized, ErrorCode::AlreadyInitialized)` before mutating state.".into(),
                                fix_preview,
                                confidence: "HIGH".into(),
                                attack_path: AttackPath {
                                    instruction: primary_ix.clone(),
                                    accounts_struct: Some(st.name.clone()),
                                    vulnerable_field: Some(f.name.clone()),
                                    missing_constraint: "#[account(init, ...)] or !account.is_initialized guard".into(),
                                    exploit_steps: vec![
                                        format!("Victim initializes `{}` with legitimate authority/balance.", f.name),
                                        format!("Attacker re-invokes `{}` passing the already-initialized `{}`.", primary_ix.as_deref().unwrap_or(&st.name), f.name),
                                        "`init_if_needed` succeeds on the existing account and overwrites authority/state.".into(),
                                    ],
                                    impact: "Account state reset and authority hijack.".into(),
                                },
                            });
                        }
                    }
                }
            }

            // SOL-011: Duplicate Mutable Accounts within the same Accounts struct
            let mut by_inner_ty: BTreeMap<String, Vec<&ParsedField>> = BTreeMap::new();
            for f in &st.fields {
                if let Some(ref inner) = f.account_inner_ty {
                    if !matches!(
                        inner.as_str(),
                        "TokenAccount" | "Mint" | "AssociatedTokenAccount"
                    ) && !inner.ends_with("::TokenAccount")
                        && !inner.ends_with("::Mint")
                    {
                        by_inner_ty.entry(inner.clone()).or_default().push(f);
                    }
                }
            }
            for (inner_ty, group) in &by_inner_ty {
                if group.len() < 2 {
                    continue;
                }
                // Collect struct-level & function-level inequality guards
                let mut guarded_pairs: HashSet<(String, String)> = HashSet::new();
                for f in &st.fields {
                    for a in &f.attrs {
                        for (r1, r2) in &a.inequality_pairs {
                            guarded_pairs.insert((r1.clone(), r2.clone()));
                            guarded_pairs.insert((r2.clone(), r1.clone()));
                        }
                    }
                }
                let mut mut_borrowed_in_any: HashSet<String> = HashSet::new();
                if let Some(fns) = related_funcs {
                    for fnx in fns {
                        for (r1, r2) in &fnx.inequality_pairs {
                            guarded_pairs.insert((r1.clone(), r2.clone()));
                            guarded_pairs.insert((r2.clone(), r1.clone()));
                        }
                        for mb in &fnx.mut_borrowed_ctx_fields {
                            mut_borrowed_in_any.insert(mb.clone());
                        }
                    }
                }

                let mut mutated_fields: Vec<&ParsedField> = group
                    .iter()
                    .copied()
                    .filter(|f| {
                        has_constraint(&f.attrs, &["mut"])
                            || mut_borrowed_in_any.contains(&f.name)
                    })
                    .collect();
                if mutated_fields.len() < 2 {
                    continue;
                }
                // Pairwise check
                let mut emitted_for_type = false;
                for i in 0..mutated_fields.len() {
                    for j in (i + 1)..mutated_fields.len() {
                        if emitted_for_type {
                            break;
                        }
                        let fa = mutated_fields[i];
                        let fb = mutated_fields[j];
                        if guarded_pairs.contains(&(fa.name.clone(), fb.name.clone())) {
                            continue;
                        }
                        // If either has `init` or `address`, or both have distinct `seeds`, they cannot alias
                        if has_constraint(&fa.attrs, &["init", "address"])
                            || has_constraint(&fb.attrs, &["init", "address"])
                        {
                            continue;
                        }
                        let seeds_a = fa.attrs.iter().find_map(|a| a.kv.get("seeds"));
                        let seeds_b = fb.attrs.iter().find_map(|a| a.kv.get("seeds"));
                        if let (Some(sa), Some(sb)) = (seeds_a, seeds_b) {
                            if sa != sb {
                                continue;
                            }
                        }
                        let snippet = if !fa.raw.is_empty() {
                            fa.raw.clone()
                        } else {
                            raw_line(&pf.lines, fa.line)
                        };
                        let addition = format!(
                            "constraint = {}.key() != {}.key() @ ErrorCode::DuplicateAccount",
                            fa.name, fb.name
                        );
                        let guard_attr = format!("#[account(mut, {})]", addition);
                        let fix_lines = make_attr_fix_lines(&snippet, &addition, &guard_attr, None);
                        findings.push(Finding {
                            rule_id: "SOL-011".into(),
                            severity: Severity::High,
                            title: format!(
                                "Duplicate Mutable Accounts `{}` & `{}` (`{}`) in `{}`",
                                fa.name, fb.name, inner_ty, st.name
                            ),
                            line: fa.line,
                            col: fa.col,
                            end_line: fb.end_line,
                            file: fname_file.clone(),
                            snippet: snippet.clone(),
                            root_cause: format!(
                                "Both `{}` and `{}` are mutable `Account<'info, {}>` fields with no aliasing constraint (`{}.key() != {}.key()`). Passing the same account twice causes stale-deserialization overwrite or double-crediting.",
                                fa.name, fb.name, inner_ty, fa.name, fb.name
                            ),
                            fix: format!(
                                "Add `#[account(constraint = {}.key() != {}.key() @ ErrorCode::DuplicateAccount)]` or `require_keys_neq!({}.key(), {}.key())`.",
                                fa.name, fb.name, fa.name, fb.name
                            ),
                            fix_preview: make_unified_diff(
                                fname_file,
                                fa.line,
                                &snippet,
                                &fix_lines,
                            ),
                            confidence: "HIGH".into(),
                            attack_path: AttackPath {
                                instruction: primary_ix.clone(),
                                accounts_struct: Some(st.name.clone()),
                                vulnerable_field: Some(format!("{}, {}", fa.name, fb.name)),
                                missing_constraint: format!("constraint = {}.key() != {}.key()", fa.name, fb.name),
                                exploit_steps: vec![
                                    format!("Attacker invokes `{}` passing the SAME `{}` pubkey for both `{}` and `{}`.", primary_ix.as_deref().unwrap_or(&st.name), inner_ty, fa.name, fb.name),
                                    "Anchor deserializes two independent copies of the same account in memory.".into(),
                                    "On instruction exit, the second serialization overwrites the first (self-transfer infinite balance / state corruption).".into(),
                                ],
                                impact: "Infinite token/balance minting via self-aliasing or silent state corruption.".into(),
                            },
                        });
                        emitted_for_type = true;
                    }
                }
                let _ = &mut mutated_fields;
            }
        }

        // 2. Function-body level checks (SOL-003, SOL-004B, SOL-005, SOL-006, SOL-008A/B, SOL-009, SOL-010C, SOL-012A)
        for func in &pf.functions {
            let ctx_fields: HashMap<String, ParsedField> = func
                .context_struct
                .as_ref()
                .and_then(|cs| structs_by_name.get(cs))
                .cloned()
                .unwrap_or_default();

            // SOL-003: Unchecked Financial Arithmetic (deduplicated per line)
            let mut sol003_lines: HashSet<usize> = HashSet::new();
            for ev in &func.arith_events {
                if sol003_lines.contains(&ev.line) {
                    continue;
                }
                let has_fin_lhs = ev.lhs_idents.iter().any(|id| is_financial_ident(id));
                let has_fin_rhs = ev.rhs_idents.iter().any(|id| is_financial_ident(id));
                if !has_fin_lhs && !has_fin_rhs {
                    continue;
                }
                // Avoid flagging pure space/size/index constants (e.g. `8 + 32` has no financial idents anyway)
                let snippet = raw_line(&pf.lines, ev.line);
                if snippet.contains("checked_") || snippet.contains("saturating_") {
                    continue;
                }
                if suppress_sol003.contains(fname_file.as_str()) {
                    // Release `overflow-checks = true` turns this wrap into a transaction abort.
                    sol003_lines.insert(ev.line);
                    sol003_suppressed_locations.push(SuppressedLocation {
                        file: fname_file.clone(),
                        line: ev.line,
                    });
                    continue;
                }
                sol003_lines.insert(ev.line);
                let patched = suggest_checked_arith_line(&snippet, &ev.op);
                let method = checked_method(&ev.op);
                let rhs = ev.expr_str.split_once(&ev.op).map_or("rhs", |(_, rhs)| rhs.trim());
                findings.push(Finding {
                    rule_id: "SOL-003".into(),
                    severity: Severity::High,
                    title: "Unchecked Arithmetic on Financial State Variable".into(),
                    line: ev.line,
                    col: ev.col,
                    end_line: ev.end_line,
                    file: fname_file.clone(),
                    snippet: snippet.clone(),
                    root_cause: format!(
                        "Raw `{}` arithmetic in `{}` wraps silently on overflow/underflow in release Solana SBF builds (unless `overflow-checks = true`), allowing balance wrap-around to `u64::MAX`.",
                        ev.op, func.name
                    ),
                    fix: format!("Use `.{method}({rhs}).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?` and set `overflow-checks = true` in `Cargo.toml`."),
                    fix_preview: make_unified_diff(fname_file, ev.line, &snippet, &[patched]),
                    confidence: "HIGH".into(),
                    attack_path: AttackPath {
                        instruction: Some(func.name.clone()),
                        accounts_struct: func.context_struct.clone(),
                        vulnerable_field: ev.lhs_idents.first().cloned(),
                        missing_constraint: method.into(),
                        exploit_steps: vec![
                            format!("Attacker supplies crafted amount to `{}` triggering `{}` wrap-around.", func.name, ev.op),
                            "In release SBF bytecode, unsigned integer underflow wraps 0 - 1 to u64::MAX.".into(),
                            "Attacker withdraws full vault liquidity using inflated balance.".into(),
                        ],
                        impact: "Integer underflow/overflow leading to total vault insolvency.".into(),
                    },
                });
            }

            // SOL-005: Non-Canonical PDA Derivation
            if !func.has_find_program_address {
                for ev in &func.pda_create_events {
                    let snippet = raw_line(&pf.lines, ev.line);
                    let patched = snippet.replace("create_program_address", "find_program_address");
                    findings.push(Finding {
                        rule_id: "SOL-005".into(),
                        severity: Severity::High,
                        title: "Non-Canonical PDA Derivation (`create_program_address`)".into(),
                        line: ev.line,
                        col: ev.col,
                        end_line: ev.end_line,
                        file: fname_file.clone(),
                        snippet: snippet.clone(),
                        root_cause: "`create_program_address` accepts non-canonical bump seeds (< 255), enabling attackers to derive duplicate PDAs for the same logical user/vault.".into(),
                        fix: "Use Anchor `seeds = [...], bump` constraints or `Pubkey::find_program_address` and store the canonical bump.".into(),
                        fix_preview: make_unified_diff(fname_file, ev.line, &snippet, &[patched]),
                        confidence: "HIGH".into(),
                        attack_path: AttackPath {
                            instruction: Some(func.name.clone()),
                            accounts_struct: func.context_struct.clone(),
                            vulnerable_field: None,
                            missing_constraint: "Pubkey::find_program_address / canonical bump".into(),
                            exploit_steps: vec![
                                format!("Attacker calls `{}` with a secondary valid bump seed (< canonical bump).", func.name),
                                "`create_program_address` derives a distinct off-curve address for the same seeds.".into(),
                                "Attacker bypasses per-user uniqueness constraints or initializes shadow state.".into(),
                            ],
                            impact: "Duplicate shadow PDAs bypassing rate limits, locks, or uniqueness invariants.".into(),
                        },
                    });
                }
            }

            // SOL-006: Unsafe Manual Account Closure (Account Revival Attack)
            let struct_has_close = if !ctx_fields.is_empty() {
                ctx_fields
                    .values()
                    .any(|f| has_constraint(&f.attrs, &["close"]))
            } else {
                local_has_anchor_close
            };
            let has_modern_close = func.has_modern_assign && func.has_modern_realloc_zero;
            let safe_closed_disc = func.has_closed_discriminator && project_has_force_defund;
            if !struct_has_close
                && !has_modern_close
                && !safe_closed_disc
                && !func.has_closed_discriminator_check
            {
                for ev in &func.manual_close_events {
                    let snippet = raw_line(&pf.lines, ev.line);
                    let detail = if func.has_closed_discriminator {
                        "Writing `CLOSED_ACCOUNT_DISCRIMINATOR` and zeroing lamports without a `force_defund` handler or `assign(&system_program::ID) + realloc(0, false)` still permits rent-exempt refund revival in the same transaction."
                    } else {
                        "Zeroing lamports manually without erasing account data and writing `CLOSED_ACCOUNT_DISCRIMINATOR` (or calling `assign(&system_program::ID)` + `realloc(0, false)`) allows an attacker to refund lamports in the same transaction and revive stale state."
                    };
                    findings.push(Finding {
                        rule_id: "SOL-006".into(),
                        severity: Severity::Medium,
                        title: "Unsafe Manual Account Closure (Account Revival Attack)".into(),
                        line: ev.line,
                        col: ev.col,
                        end_line: ev.end_line,
                        file: fname_file.clone(),
                        snippet: snippet.clone(),
                        root_cause: detail.into(),
                        fix: "Use Anchor's declarative `#[account(mut, close = destination)]` constraint instead of manual lamport manipulation.".into(),
                        fix_preview: make_unified_diff(
                            fname_file,
                            ev.line,
                            &snippet,
                            &[
                                "// Use `#[account(mut, close = destination)]` on the closed account,".into(),
                                "// or pair `**account.lamports.borrow_mut() = 0;` with `account.assign(&system_program::ID); account.realloc(0, false)?;`".into(),
                            ],
                        ),
                        confidence: "HIGH".into(),
                        attack_path: AttackPath {
                            instruction: Some(func.name.clone()),
                            accounts_struct: func.context_struct.clone(),
                            vulnerable_field: None,
                            missing_constraint: "#[account(mut, close = destination)] or assign+realloc(0)".into(),
                            exploit_steps: vec![
                                format!("Attacker bundles `{}` with a trailing SystemProgram transfer refunding rent-exempt lamports in the same transaction.", func.name),
                                "Because the account remains owned by the program and retains stale data/rent, Solana runtime does not garbage-collect it.".into(),
                                "Attacker replays subsequent instructions against the revived account.".into(),
                            ],
                            impact: "Account revival enabling double-withdrawal or replay of closed state.".into(),
                        },
                    });
                }
            }

            // SOL-004B: Raw invoke() / invoke_signed() without typed CpiContext or typed SPL/System builder
            if !func.has_cpi_context_new {
                for ev in &func.invoke_events {
                    let typed_programs: HashSet<String> = ctx_fields
                        .iter()
                        .filter(|(_, f)| is_typed_program_field(f))
                        .map(|(name, _)| name.clone())
                        .collect();
                    if invoke_args_program_pinned(&ev.raw_args, &func.body_text, &typed_programs) {
                        continue;
                    }
                    if !is_typed_raw_invoke(func, &ev.ix_var, ev.line, &ctx_fields) {
                        let snippet = raw_line(&pf.lines, ev.line);
                        findings.push(Finding {
                            rule_id: "SOL-004".into(),
                            severity: Severity::High,
                            title: "Raw `invoke()` CPI Without Typed `CpiContext` Verification".into(),
                            line: ev.line,
                            col: ev.col,
                            end_line: ev.end_line,
                            file: fname_file.clone(),
                            snippet: snippet.clone(),
                            root_cause: "Raw `solana_program::program::invoke` bypasses Anchor's `Program<'info, T>` program-ID validation, risking arbitrary CPI redirection.".into(),
                            fix: "Use Anchor `CpiContext::new(ctx.accounts.token_program.to_account_info(), ...)` with a typed `Program<'info, T>`.".into(),
                            fix_preview: make_unified_diff(
                                fname_file,
                                ev.line,
                                &snippet,
                                &["// Replace raw invoke() with typed Anchor CpiContext::new(ctx.accounts.token_program.to_account_info(), ...)".into()],
                            ),
                            confidence: "HIGH".into(),
                            attack_path: AttackPath {
                                instruction: Some(func.name.clone()),
                                accounts_struct: func.context_struct.clone(),
                                vulnerable_field: None,
                                missing_constraint: "CpiContext::new with typed Program<'info, T>".into(),
                                exploit_steps: vec![
                                    format!("`{}` builds an unverified Instruction and calls raw `{}`.", func.name, ev.kind),
                                    "Attacker substitutes a malicious program ID into the CPI target account.".into(),
                                    "Malicious program executes with caller's signer/PDA authority.".into(),
                                ],
                                impact: "Arbitrary CPI execution and unauthorized asset transfers.".into(),
                            },
                        });
                    }
                }
            }

            // SOL-008A: Token-2022 Dangerous Extensions (TransferHook / PermanentDelegate)
            for ev in &func.t2022_ext_events {
                let has_nearby_val = func.validation_lines.iter().any(|&vl| {
                    let lo = ev.line.saturating_sub(6);
                    let hi = ev.line + 5;
                    vl >= lo && vl <= hi
                });
                if !has_nearby_val {
                    let snippet = raw_line(&pf.lines, ev.line);
                    findings.push(Finding {
                        rule_id: "SOL-008".into(),
                        severity: Severity::High,
                        title: format!(
                            "Unvalidated Token-2022 `{}` Extension Authority",
                            ev.ext_kind
                        ),
                        line: ev.line,
                        col: ev.col,
                        end_line: ev.end_line,
                        file: fname_file.clone(),
                        snippet: snippet.clone(),
                        root_cause: format!(
                            "Token-2022 `{}` grants its configured authority power to block transfers or seize/redelegate tokens from any holder; no validation or whitelist of that authority is enforced.",
                            ev.ext_kind
                        ),
                        fix: "Constrain the extension authority with `#[account(address = trusted_authority::ID)]` and validate config via `require!`/`assert!` before enabling the extension.".into(),
                        fix_preview: make_unified_diff(
                            fname_file,
                            ev.line,
                            &snippet,
                            &[
                                "require_keys_eq!(extension_authority, expected_trusted_authority, ErrorCode::UntrustedExtensionAuthority);".into(),
                                snippet.clone(),
                            ],
                        ),
                        confidence: "HIGH".into(),
                        attack_path: AttackPath {
                            instruction: Some(func.name.clone()),
                            accounts_struct: func.context_struct.clone(),
                            vulnerable_field: None,
                            missing_constraint: "require_keys_eq! / extension authority allowlist".into(),
                            exploit_steps: vec![
                                format!("`{}` configures or modifies Token-2022 `{}` without validating the authority.", func.name, ev.ext_kind),
                                "An untrusted PermanentDelegate can burn/transfer any holder's tokens, or a malicious TransferHook can brick all transfers.".into(),
                            ],
                            impact: "Unilateral seizure of user Token-2022 balances or permanent transfer DoS.".into(),
                        },
                    });
                }
            }

            // SOL-008B: Token-2022 CPI with unvalidated token program
            let fn_has_t2022_param = func
                .params
                .iter()
                .any(|p| is_validated_t2022_type(&p.ty));
            for ev in &func.t2022_cpi_events {
                let (has_t2022_prog, has_legacy_token, has_untyped_token) = if !ctx_fields.is_empty()
                {
                    (
                        fn_has_t2022_param || ctx_fields.values().any(is_validated_t2022_field),
                        ctx_fields
                            .values()
                            .any(|f| f.ty.contains("Program<") && f.ty.contains("Token")),
                        ctx_fields.iter().any(|(k, f)| {
                            is_untyped_field(f) && k.to_lowercase().contains("token")
                        }),
                    )
                } else {
                    (
                        fn_has_t2022_param || local_validated_t2022,
                        local_has_legacy_token,
                        local_has_untyped_token,
                    )
                };
                let is_t2022_context = ev.is_explicit_t2022 || func.has_t2022_mention;
                if !has_t2022_prog && (is_t2022_context || has_untyped_token || !has_legacy_token) {
                    let snippet = raw_line(&pf.lines, ev.line);
                    findings.push(Finding {
                        rule_id: "SOL-008".into(),
                        severity: Severity::High,
                        title: format!(
                            "Token-2022 `{}` CPI With Unvalidated Token Program",
                            ev.fn_name
                        ),
                        line: ev.line,
                        col: ev.col,
                        end_line: ev.end_line,
                        file: fname_file.clone(),
                        snippet: snippet.clone(),
                        root_cause: format!(
                            "`{}` is invoked without a typed `Program<'info, Token2022>` or `Interface<'info, TokenInterface>` / `#[account(address = spl_token_2022::ID)]` constraint; an attacker can substitute a spoofed token program.",
                            ev.fn_name
                        ),
                        fix: "Declare `pub token_program: Program<'info, Token2022>,` (or `Interface<'info, TokenInterface>`) and pass its `to_account_info()` into `CpiContext::new`.".into(),
                        fix_preview: make_unified_diff(
                            fname_file,
                            ev.line,
                            &snippet,
                            &[
                                "// Ensure `pub token_program: Interface<'info, TokenInterface>,` in Accounts struct".into(),
                                snippet.clone(),
                            ],
                        ),
                        confidence: "HIGH".into(),
                        attack_path: AttackPath {
                            instruction: Some(func.name.clone()),
                            accounts_struct: func.context_struct.clone(),
                            vulnerable_field: Some("token_program".into()),
                            missing_constraint: "Interface<'info, TokenInterface> or Program<'info, Token2022>".into(),
                            exploit_steps: vec![
                                format!("`{}` executes Token-2022 CPI `{}` without a verified Token-2022 program account.", func.name, ev.fn_name),
                                "Attacker passes a spoofed program ID in `token_program`.".into(),
                                "Spoofed CPI returns Ok(()) without moving real funds.".into(),
                            ],
                            impact: "Fake token minting/transfers bypassing Token-2022 extension checks.".into(),
                        },
                    });
                }
            }

            // SOL-009 & SOL-010C: CPI Signer Propagation & Shared-PDA Signer Seeds
            for ev in &func.cpi_signer_events {
                // Expand local seed variable definitions referenced in seeds_idents
                let mut all_seed_idents: Vec<String> = ev.seeds_idents.clone();
                let mut all_seed_ctx_fields: Vec<(String, Option<String>)> =
                    ev.seeds_ctx_account_fields.clone();
                let mut seed_text_combined = ev.seeds_arg_str.clone();
                for sid in &ev.seeds_idents {
                    if let Some(def) = func.seed_var_defs.get(sid) {
                        all_seed_idents.extend(def.idents.clone());
                        all_seed_ctx_fields.extend(def.ctx_account_fields.clone());
                        seed_text_combined.push('\n');
                        seed_text_combined.push_str(&def.raw_str);
                        // Second-level expansion (e.g., `let seeds = ...; let signer_seeds = &[&seeds[..]];`)
                        for inner_id in &def.idents {
                            if let Some(def2) = func.seed_var_defs.get(inner_id) {
                                all_seed_idents.extend(def2.idents.clone());
                                all_seed_ctx_fields.extend(def2.ctx_account_fields.clone());
                                seed_text_combined.push('\n');
                                seed_text_combined.push_str(&def2.raw_str);
                            }
                        }
                    }
                }

                // SOL-009 checks apply to CpiContext::new_with_signer and invoke_signed
                if ev.kind == "CpiContext::new_with_signer" || ev.kind == "invoke_signed" {
                    let user_seed_params: Vec<&String> = func
                        .params
                        .iter()
                        .filter(|p| {
                            is_seed_param_name(&p.name)
                                && !(func.context_struct.is_none()
                                    && func.has_find_program_address
                                    && p.is_ref)
                        })
                        .map(|p| &p.name)
                        .collect();

                    let mut untyped_target: Vec<String> = Vec::new();
                    for pf_name in &ev.first_arg_ctx_fields {
                        if let Some(f) = ctx_fields.get(pf_name) {
                            if is_untyped_field(f) {
                                untyped_target.push(pf_name.clone());
                            }
                        } else if ctx_fields.is_empty() {
                            let matched: Vec<&ParsedField> = pf
                                .accounts_structs
                                .iter()
                                .flat_map(|st| st.fields.iter())
                                .filter(|f| f.name == *pf_name)
                                .collect();
                            if !matched.is_empty() && matched.iter().all(|f| is_untyped_field(f)) {
                                untyped_target.push(pf_name.clone());
                            } else if matched.is_empty()
                                && matches!(
                                    pf_name.as_str(),
                                    "token_program"
                                        | "token2022_program"
                                        | "transfer_hook_program"
                                )
                            {
                                untyped_target.push(pf_name.clone());
                            }
                        }
                    }
                    if ctx_fields.is_empty()
                        && untyped_target.is_empty()
                        && ev.kind == "CpiContext::new_with_signer"
                    {
                        if let Some(ref hp) = ev.first_arg_first_ident {
                            if func
                                .params
                                .iter()
                                .any(|p| p.name == *hp && is_raw_unchecked_type(&p.ty))
                            {
                                untyped_target.push(hp.clone());
                            }
                        }
                    }

                    let user_controlled_seeds: Vec<String> = user_seed_params
                        .iter()
                        .filter(|&&p| all_seed_idents.iter().any(|id| id == p))
                        .map(|p| (*p).clone())
                        .collect();

                    let has_bump_ident = all_seed_idents
                        .iter()
                        .any(|id| id.to_lowercase().contains("bump"));
                    let missing_canonical_bump = !all_seed_ctx_fields.is_empty() && !has_bump_ident;

                    if !untyped_target.is_empty()
                        || !user_controlled_seeds.is_empty()
                        || missing_canonical_bump
                    {
                        let mut reasons = Vec::new();
                        if !untyped_target.is_empty() {
                            reasons.push(format!(
                                "unchecked target program account `{}`",
                                untyped_target[0]
                            ));
                        }
                        if !user_controlled_seeds.is_empty() {
                            reasons.push(format!(
                                "user-controlled signer seed parameter `{}`",
                                user_controlled_seeds[0]
                            ));
                        }
                        if missing_canonical_bump && user_controlled_seeds.is_empty() {
                            reasons.push(
                                "PDA signer seeds without a canonical `bump` constraint".into(),
                            );
                        }
                        let snippet = raw_line(&pf.lines, ev.line);
                        findings.push(Finding {
                            rule_id: "SOL-009".into(),
                            severity: Severity::High,
                            title: "Unsafe CPI Signer Propagation".into(),
                            line: ev.line,
                            col: ev.col,
                            end_line: ev.end_line,
                            file: fname_file.clone(),
                            snippet: snippet.clone(),
                            root_cause: format!(
                                "`{}` uses {}, enabling CPI authority spoofing or arbitrary PDA signer derivation.",
                                ev.kind,
                                reasons.join(" and ")
                            ),
                            fix: "Use a typed `Program<'info, T>` target and canonical PDA seeds bound by `#[account(seeds = [...], bump = account.bump)]`, never caller-supplied bump/seed parameters.".into(),
                            fix_preview: make_unified_diff(
                                fname_file,
                                ev.line,
                                &snippet,
                                &[
                                    "// Use typed Program<'info, T> and stored canonical `account.bump` in signer seeds".into(),
                                    snippet.clone(),
                                ],
                            ),
                            confidence: "HIGH".into(),
                            attack_path: AttackPath {
                                instruction: Some(func.name.clone()),
                                accounts_struct: func.context_struct.clone(),
                                vulnerable_field: untyped_target.first().cloned(),
                                missing_constraint: "Typed Program<'info, T> + canonical stored bump".into(),
                                exploit_steps: vec![
                                    format!("`{}` propagates PDA signer authority via `{}`.", func.name, ev.kind),
                                    format!("Vulnerability: {}.", reasons.join("; ")),
                                    "Attacker redirects signed CPI or signs on behalf of an unintended PDA.".into(),
                                ],
                                impact: "Hijacked PDA signature authorizing unauthorized CPI transfers.".into(),
                            },
                        });
                    }
                }

                // SOL-010C: Shared / Unscoped PDA Signer Seeds (e.g. Coral 8-pda-sharing)
                if !ctx_fields.is_empty() && !all_seed_ctx_fields.is_empty() {
                    let non_bump_refs: Vec<&(String, Option<String>)> = all_seed_ctx_fields
                        .iter()
                        .filter(|(_, sub)| {
                            sub.as_deref()
                                .map(|s| !s.to_lowercase().contains("bump"))
                                .unwrap_or(true)
                        })
                        .collect();

                    let has_scoped_seed = non_bump_refs.iter().any(|(acct, sub)| {
                        is_scoping_ident(acct)
                            || sub.as_deref().map(is_scoping_ident).unwrap_or(false)
                    });

                    if !has_scoped_seed && !non_bump_refs.is_empty() {
                        // Flag if the seed derives from a shared domain field (e.g. `pool.mint`) on an account lacking `seeds = [...]`
                        for (acct, sub_opt) in &non_bump_refs {
                            if let Some(sub) = sub_opt {
                                let sub_low = sub.to_lowercase();
                                let is_shared_domain = matches!(
                                    sub_low.as_str(),
                                    "mint" | "token_mint" | "pool_mint" | "asset_mint" | "global"
                                );
                                let acct_lacks_pda_seeds = ctx_fields
                                    .get(acct)
                                    .map(|f| !has_constraint(&f.attrs, &["seeds"]))
                                    .unwrap_or(false);
                                if is_shared_domain && acct_lacks_pda_seeds {
                                    let snippet = raw_line(&pf.lines, ev.line);
                                    findings.push(Finding {
                                        rule_id: "SOL-010".into(),
                                        severity: Severity::High,
                                        title: format!(
                                            "Shared Unscoped PDA Signer Seed (`{}.{}`) Without PDA Constraint",
                                            acct, sub
                                        ),
                                        line: ev.line,
                                        col: ev.col,
                                        end_line: ev.end_line,
                                        file: fname_file.clone(),
                                        snippet: snippet.clone(),
                                        root_cause: format!(
                                            "PDA signer seeds in `{}` use shared global domain `{}.{}` without a user/destination-scoped key and `{}` lacks `#[account(seeds = [...], bump = ...)]`. Different pools/users share the same PDA authority, enabling cross-pool vault drain.",
                                            func.name, acct, sub, acct
                                        ),
                                        fix: format!(
                                            "Scope signer seeds to a unique owner/destination key (e.g. `withdraw_destination.key().as_ref()`) and enforce `#[account(seeds = [...], bump = {}.bump)]` on `{}`.",
                                            acct, acct
                                        ),
                                        fix_preview: make_unified_diff(
                                            fname_file,
                                            ev.line,
                                            &snippet,
                                            &[
                                                format!("// Scope PDA seeds to unique destination/authority + enforce #[account(seeds = [...], bump = {}.bump)]", acct),
                                                snippet.clone(),
                                            ],
                                        ),
                                        confidence: "HIGH".into(),
                                        attack_path: AttackPath {
                                            instruction: Some(func.name.clone()),
                                            accounts_struct: func.context_struct.clone(),
                                            vulnerable_field: Some(acct.clone()),
                                            missing_constraint: format!("#[account(seeds = [withdraw_destination.key().as_ref()], bump = {}.bump)]", acct),
                                            exploit_steps: vec![
                                                format!("Attacker initializes a fake `{}` pointing to victim's vault and attacker's withdrawal destination, sharing the same `{}`.", acct, sub),
                                                format!("`{}` signs the token transfer using only `{}.{}` + bump.", func.name, acct, sub),
                                                "Shared PDA authority approves draining victim's vault into attacker's account.".into(),
                                            ],
                                            impact: "Cross-pool PDA authority sharing enabling full drain of sibling vaults.".into(),
                                        },
                                    });
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            // SOL-012A: Manual Borsh try_from_slice + serialize on untyped AccountInfo without init guard
            for ev in &func.manual_init_events {
                if func.manual_guarded_accounts.contains(&ev.account_field) {
                    continue;
                }
                let is_untyped_uninit = ctx_fields
                    .get(&ev.account_field)
                    .map(|f| is_raw_unchecked_type(&f.ty) && !has_constraint(&f.attrs, &["init"]))
                    .unwrap_or(false);
                if is_untyped_uninit {
                    let snippet = raw_line(&pf.lines, ev.line);
                    findings.push(Finding {
                        rule_id: "SOL-012".into(),
                        severity: Severity::Critical,
                        title: format!(
                            "Missing Initialization Guard on Manual Account Write (`{}`)",
                            ev.account_field
                        ),
                        line: ev.line,
                        col: ev.col,
                        end_line: ev.end_line,
                        file: fname_file.clone(),
                        snippet: snippet.clone(),
                        root_cause: format!(
                            "`{}` deserializes and re-serializes raw AccountInfo `{}` without Anchor `#[account(init, ...)]` or an `is_initialized`/discriminator check, allowing attackers to re-initialize existing accounts and overwrite authority.",
                            func.name, ev.account_field
                        ),
                        fix: format!(
                            "Replace raw `AccountInfo` with `#[account(init, payer = authority, space = 8 + State::INIT_SPACE)] pub {}: Account<'info, State>,` or verify `!state.is_initialized`.",
                            ev.account_field
                        ),
                        fix_preview: make_unified_diff(
                            fname_file,
                            ev.line,
                            &snippet,
                            &[
                                format!("require!(!{}.is_initialized, ErrorCode::AlreadyInitialized);", ev.account_field),
                                snippet.clone(),
                            ],
                        ),
                        confidence: "HIGH".into(),
                        attack_path: AttackPath {
                            instruction: Some(func.name.clone()),
                            accounts_struct: func.context_struct.clone(),
                            vulnerable_field: Some(ev.account_field.clone()),
                            missing_constraint: "#[account(init, ...)] or !is_initialized check".into(),
                            exploit_steps: vec![
                                format!("Attacker calls `{}` targeting an already-initialized victim `{}` account.", func.name, ev.account_field),
                                "Handler overwrites authority/state and serializes back without checking prior initialization.".into(),
                                "Attacker assumes full control over the victim's existing account.".into(),
                            ],
                            impact: "Re-initialization takeover of existing protocol/user accounts.".into(),
                        },
                    });
                }
            }
        }
    }

    // 3. Cross-file / Cross-struct PDA Seed Collision Check (SOL-010B)
    for (norm, uses) in &seen_seeds {
        if uses.len() < 2 {
            continue;
        }
        let distinct_struct_fields: HashSet<(&str, &str)> = uses
            .iter()
            .map(|(st, _, fnm, _, _, _)| (st.as_str(), fnm.as_str()))
            .collect();
        // Distinct logical accounts: different field names or different inner account types
        let distinct_logical: HashSet<(&str, &str)> = uses
            .iter()
            .map(|(_, _, fnm, ity, _, _)| (fnm.as_str(), ity.as_str()))
            .collect();
        let has_unscoped = uses.iter().any(|(_, _, _, _, scoped, _)| !scoped);
        if distinct_struct_fields.len() > 1 && distinct_logical.len() > 1 && has_unscoped {
            let first = &uses[0];
            let mut label_list: Vec<String> = distinct_struct_fields
                .iter()
                .map(|(s, f)| format!("{}.{}", s, f))
                .collect();
            label_list.sort();
            let snippet = lines_by_file
                .get(&first.5)
                .map(|ls| raw_line(ls, first.1))
                .unwrap_or_default();
            findings.push(Finding {
                rule_id: "SOL-010".into(),
                severity: Severity::High,
                title: "PDA Seed Collision Risk (Duplicate/Unscoped Seeds)".into(),
                line: first.1,
                col: 1,
                end_line: first.1,
                file: first.5.clone(),
                snippet: snippet.clone(),
                root_cause: format!(
                    "Identical PDA seeds `{}` are reused across multiple accounts ({}) without an owner/authority discriminator, risking account collision.",
                    norm,
                    label_list.join(", ")
                ),
                fix: "Include a unique namespace and authority key in seeds (e.g. `[b\"vault\", authority.key().as_ref()]`) and enforce `bump` per account.".into(),
                fix_preview: make_unified_diff(
                    &first.5,
                    first.1,
                    &snippet,
                    &make_attr_fix_lines(
                        &snippet,
                        "bump",
                        &format!("#[account(mut, seeds = [b\"{}_ns\", authority.key().as_ref()], bump)]", first.2),
                        None,
                    ),
                ),
                confidence: "HIGH".into(),
                attack_path: AttackPath {
                    instruction: None,
                    accounts_struct: Some(first.0.clone()),
                    vulnerable_field: Some(first.2.clone()),
                    missing_constraint: "Unique namespace seed + authority/owner pubkey".into(),
                    exploit_steps: vec![
                        format!("Multiple accounts ({}) derive PDAs using identical unscoped seeds `{}`.", label_list.join(", "), norm),
                        "Both structs resolve to the exact same on-chain PDA address.".into(),
                        "Account data collides or one instruction overwrites another's state.".into(),
                    ],
                    impact: "Cross-account PDA collision and state corruption.".into(),
                },
            });
        }
    }

    // Deduplicate findings identically to v1.0: (rule_id, line, file, title)
    let mut seen_keys: HashSet<(String, usize, String, String)> = HashSet::new();
    let mut uniq: Vec<Finding> = Vec::new();
    for f in findings {
        let key = (f.rule_id.clone(), f.line, f.file.clone(), f.title.clone());
        if seen_keys.insert(key) {
            uniq.push(f);
        }
    }

    let penalty: i32 = uniq.iter().map(|f| f.severity.weight()).sum();
    let score = (100 - penalty).max(0);
    let review = !parse_warnings.is_empty() || !sol003_suppressed_locations.is_empty();
    let grade = if review {
        "REVIEW"
    } else if score >= 95 {
        "A+"
    } else if score >= 85 {
        "A"
    } else if score >= 70 {
        "B"
    } else if score >= 50 {
        "C"
    } else {
        "F"
    }
    .to_string();

    let mut counts = BTreeMap::new();
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"] {
        counts.insert(sev.to_string(), 0usize);
    }
    for f in &uniq {
        *counts.entry(f.severity.as_str().to_string()).or_insert(0) += 1;
    }

    let account_graph = build_account_graph(&parsed_files);

    AuditReport {
        engine: "solguard-ast-rust-syn-2.0".into(),
        engine_version: env!("CARGO_PKG_VERSION").into(),
        filename: files[0].0.clone(),
        files_scanned: files.iter().map(|(f, _)| f.clone()).collect(),
        lines_scanned: total_lines,
        security_score: (!review).then_some(score),
        grade,
        counts,
        total_findings: uniq.len(),
        findings: uniq,
        parse_warnings,
        account_graph,
        release_overflow_checks: !suppress_sol003.is_empty(),
        sol003_suppressed: sol003_suppressed_locations.len(),
        sol003_suppressed_locations,
    }
}
