use proc_macro2::Span;
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, BinOp, Block, Expr, ExprAssign, ExprBinary, ExprCall, ExprIf, ExprMacro,
    ExprMethodCall, ExprReference, Fields, ImplItemFn, ItemFn, ItemImpl, ItemMod, ItemStruct,
    Local, Meta, Pat, Stmt, UnOp, Visibility,
};
use walkdir::WalkDir;

#[derive(Debug, Serialize, Deserialize, Clone)]
struct AccountAttrInfo {
    flags: Vec<String>,
    kv: BTreeMap<String, String>,
    raw: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct AccountFieldInfo {
    name: String,
    ty: String,
    line: usize,
    attr_start_line: usize,
    has_check_comment: bool,
    raw: String,
    attrs: Vec<AccountAttrInfo>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct AccountStructInfo {
    name: String,
    line: usize,
    end_line: usize,
    fields: Vec<AccountFieldInfo>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct StateFieldInfo {
    name: String,
    ty: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct StateStructInfo {
    name: String,
    line: usize,
    is_anchor_account: bool,
    fields: Vec<StateFieldInfo>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct FnParamInfo {
    name: String,
    ty: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct ArithOpInfo {
    line: usize,
    op: String,
    lhs: String,
    rhs: String,
    expr: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
struct ImperativeChecksInfo {
    checked_signers: Vec<String>,
    checked_owners: Vec<String>,
    checked_keys: Vec<String>,
    checked_data_owners: Vec<String>,
    checked_discriminators: Vec<String>,
    checked_distinct_pairs: Vec<[String; 2]>,
    has_discriminator_guard: bool,
    writes_closed_discriminator: bool,
    has_modern_close: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct CpiCallInfo {
    kind: String,
    line: usize,
    snippet: String,
    program_arg: String,
    resolved_seeds: Vec<String>,
    inline_spl_program_field: Option<String>,
    is_system_ix: bool,
    ix_program_mutated: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct PdaSeedInfo {
    seeds: String,
    line: usize,
    has_bump: bool,
    struct_name: String,
    field_name: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct FunctionInfo {
    name: String,
    is_pub: bool,
    impl_target: Option<String>,
    in_program_mod: bool,
    context_struct: Option<String>,
    params: Vec<FnParamInfo>,
    start_line: usize,
    end_line: usize,
    arith_ops: Vec<ArithOpInfo>,
    imperative_checks: ImperativeChecksInfo,
    cpi_calls: Vec<CpiCallInfo>,
    manual_lamport_zero_lines: Vec<usize>,
    mut_account_refs: Vec<String>,
    raw_deser_accounts: Vec<String>,
    raw_ser_accounts: Vec<String>,
    create_pda_lines: Vec<usize>,
    has_find_pda: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct ParsedFile {
    filename: String,
    engine: String,
    parse_ok: bool,
    parse_error: Option<String>,
    accounts_structs: Vec<AccountStructInfo>,
    state_structs: Vec<StateStructInfo>,
    functions: Vec<FunctionInfo>,
    cpi_calls: Vec<CpiCallInfo>,
    pda_seeds: Vec<PdaSeedInfo>,
}

fn build_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn raw_line_at(lines: &[&str], line_1: usize) -> String {
    if line_1 >= 1 && line_1 <= lines.len() {
        lines[line_1 - 1].trim().to_string()
    } else {
        String::new()
    }
}

fn line_col_to_byte(src: &str, line_starts: &[usize], line_1: usize, col_0: usize) -> usize {
    if line_1 == 0 || line_1 > line_starts.len() {
        return src.len();
    }
    let start = line_starts[line_1 - 1];
    let slice = &src[start..];
    let mut chars = slice.char_indices();
    for _ in 0..col_0 {
        if chars.next().is_none() {
            return src.len();
        }
    }
    match chars.next() {
        Some((rel, _)) => start + rel,
        None => src.len(),
    }
}

fn slice_span(src: &str, line_starts: &[usize], span: Span) -> String {
    let s = span.start();
    let e = span.end();
    let b0 = line_col_to_byte(src, line_starts, s.line, s.column);
    let b1 = line_col_to_byte(src, line_starts, e.line, e.column);
    if b0 <= b1 && b1 <= src.len() {
        src[b0..b1].to_string()
    } else {
        String::new()
    }
}

fn normalize_rust_tokens(raw: &str) -> String {
    // Compact spaces around Rust punctuation produced by quote::ToTokens, preserving strings.
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            i += 1;
            continue;
        }
        out.push(ch);
        i += 1;
    }

    // Apply clean punctuation normalization outside literals on type/expr strings.
    let mut s = out;
    for (pat, rep) in [
        (" :: ", "::"),
        (":: ", "::"),
        (" ::", "::"),
        (" < ", "<"),
        ("< ", "<"),
        (" <", "<"),
        (" >", ">"),
        ("> ", ">"),
        (" . ", "."),
        (". ", "."),
        (" .", "."),
        (" , ", ", "),
        (" ,", ","),
        ("( ", "("),
        (" (", "("),
        (" )", ")"),
        ("[ ", "["),
        (" ]", "]"),
        ("& ", "&"),
        ("' ", "'"),
        (" ;", ";"),
        (" ?", "?"),
        (" !", "!"),
    ] {
        // Loop until stable for nested generics like `Option<Signer<'info>>`
        while s.contains(pat) {
            s = s.replace(pat, rep);
        }
    }
    // Restore readable spacing after keywords/operators
    for (pat, rep) in [
        ("mut(", "mut ("),
        ("&mut", "&mut "),
        ("as_", "as_"),
        ("-> ", "-> "),
        ("->", " -> "),
    ] {
        if pat == "&mut" {
            // Avoid double space
            s = s.replace("&mut ", "&mut\x00");
            s = s.replace("&mut", "&mut ");
            s = s.replace("&mut\x00", "&mut ");
        } else if pat == "->" {
            s = s.replace(" -> ", "\x01");
            s = s.replace("->", " -> ");
            s = s.replace("\x01", " -> ");
        } else {
            s = s.replace(pat, rep);
        }
    }
    s.trim().to_string()
}

fn tokens_string<T: ToTokens>(node: &T) -> String {
    normalize_rust_tokens(&node.to_token_stream().to_string())
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut r = 0i32;
    let mut sq = 0i32;
    let mut ang = 0i32;
    let mut br = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for ch in s.chars() {
        if in_str {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                cur.push(ch);
            }
            '(' => {
                r += 1;
                cur.push(ch);
            }
            ')' => {
                r = (r - 1).max(0);
                cur.push(ch);
            }
            '[' => {
                sq += 1;
                cur.push(ch);
            }
            ']' => {
                sq = (sq - 1).max(0);
                cur.push(ch);
            }
            '<' => {
                ang += 1;
                cur.push(ch);
            }
            '>' => {
                ang = (ang - 1).max(0);
                cur.push(ch);
            }
            '{' => {
                br += 1;
                cur.push(ch);
            }
            '}' => {
                br = (br - 1).max(0);
                cur.push(ch);
            }
            ',' if r == 0 && sq == 0 && ang == 0 && br == 0 => {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    parts.push(t);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let tail = cur.trim().to_string();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn parse_account_attr_text(inner: &str) -> AccountAttrInfo {
    let mut flags = Vec::new();
    let mut kv = BTreeMap::new();
    for item in split_top_level_commas(inner) {
        if item.is_empty() {
            continue;
        }
        // Split on first single '=' not part of '==', '!=', '<=', '>=' and outside parens/brackets
        let bytes = item.as_bytes();
        let mut eq_idx: Option<usize> = None;
        let mut depth = 0i32;
        let mut in_str = false;
        let mut esc = false;
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = (depth - 1).max(0),
                b'=' if depth == 0 => {
                    let prev = if i > 0 { bytes[i - 1] } else { 0 };
                    let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                    if prev != b'=' && prev != b'!' && prev != b'<' && prev != b'>' && next != b'='
                    {
                        eq_idx = Some(i);
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if let Some(pos) = eq_idx {
            let k = item[..pos].trim();
            let v = item[pos + 1..].trim();
            let valid_key = !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':');
            if valid_key {
                kv.insert(k.to_string(), v.to_string());
                continue;
            }
        }
        flags.push(item);
    }
    AccountAttrInfo {
        flags,
        kv,
        raw: inner.trim().to_string(),
    }
}

fn has_derive_accounts(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        if attr.path().is_ident("derive") {
            let mut found = false;
            let _ = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("Accounts")
                    || meta
                        .path
                        .segments
                        .last()
                        .map(|s| s.ident == "Accounts")
                        .unwrap_or(false)
                {
                    found = true;
                }
                Ok(())
            });
            if found {
                return true;
            }
        }
    }
    false
}

fn has_program_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("program")
            || a.path()
                .segments
                .last()
                .map(|s| s.ident == "program")
                .unwrap_or(false)
    })
}

fn has_check_doc_attr(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        if attr.path().is_ident("doc") {
            if let Meta::NameValue(nv) = &attr.meta {
                if let Expr::Lit(el) = &nv.value {
                    if let syn::Lit::Str(ls) = &el.lit {
                        let txt = ls.value();
                        if txt.contains("CHECK:") || txt.contains("CHECK ") {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn extract_account_attrs(
    attrs: &[Attribute],
    src: &str,
    line_starts: &[usize],
) -> Vec<AccountAttrInfo> {
    let mut out = Vec::new();
    for attr in attrs {
        if attr.path().is_ident("account") {
            if let Meta::List(ml) = &attr.meta {
                let raw_attr = slice_span(src, line_starts, attr.span());
                let inner = if let (Some(lp), Some(rp)) = (raw_attr.find('('), raw_attr.rfind(')'))
                {
                    if lp < rp {
                        raw_attr[lp + 1..rp].to_string()
                    } else {
                        ml.tokens.to_string()
                    }
                } else {
                    ml.tokens.to_string()
                };
                out.push(parse_account_attr_text(&inner));
            }
        }
    }
    out
}

fn extract_context_struct_from_ty(ty_str: &str) -> Option<String> {
    // Match Context<Withdraw> or Context<'_, '_, '_, 'info, Withdraw<'info>>
    let idx = ty_str.find("Context<")?;
    let rest = &ty_str[idx + "Context<".len()..];
    // Find matching '>'
    let mut depth = 1i32;
    let mut end = rest.len();
    for (i, ch) in rest.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    end = i;
                    break;
                }
            }
            _ => {}
        }
    }
    let inside = &rest[..end];
    for part in split_top_level_commas(inside) {
        let p = part.trim();
        if p.starts_with('\'') || p.is_empty() {
            continue;
        }
        // Take leading identifier before '<' or '::'
        let ident = p
            .split('<')
            .next()
            .unwrap_or(p)
            .rsplit("::")
            .next()
            .unwrap_or(p)
            .trim();
        if !ident.is_empty()
            && ident
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Some(ident.to_string());
        }
    }
    None
}

fn extract_ctx_account_name(expr_str: &str, aliases: &HashMap<String, String>) -> Option<String> {
    let s = expr_str.trim().trim_start_matches('&').trim_start_matches('*').trim();
    if let Some(pos) = s.find("ctx.accounts.") {
        let after = &s[pos + "ctx.accounts.".len()..];
        let ident: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !ident.is_empty() {
            return Some(ident);
        }
    }
    // Check alias root
    let root: String = s
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if let Some(mapped) = aliases.get(&root) {
        return Some(mapped.clone());
    }
    None
}

fn block_returns_err(block: &Block) -> bool {
    let txt = tokens_string(block);
    txt.contains("return Err(")
        || txt.contains("Err(ProgramError")
        || txt.contains("Err(error!(")
        || txt.contains("return err!(")
        || txt.contains("panic!(")
}

fn expr_returns_err(expr: &Expr) -> bool {
    let txt = tokens_string(expr);
    txt.contains("return Err(")
        || txt.contains("Err(ProgramError")
        || txt.contains("Err(error!(")
        || txt.contains("return err!(")
        || txt.contains("panic!(")
}

fn flatten_array_expr(expr: &Expr, seed_bindings: &HashMap<String, Vec<String>>) -> Vec<String> {
    match expr {
        Expr::Reference(r) => flatten_array_expr(&r.expr, seed_bindings),
        Expr::Group(g) => flatten_array_expr(&g.expr, seed_bindings),
        Expr::Paren(p) => flatten_array_expr(&p.expr, seed_bindings),
        Expr::Array(arr) => {
            let mut res = Vec::new();
            for elem in &arr.elems {
                let sub = flatten_array_expr(elem, seed_bindings);
                if sub.is_empty() {
                    res.push(tokens_string(elem));
                } else {
                    res.extend(sub);
                }
            }
            res
        }
        Expr::Index(idx) => {
            // e.g. &seeds[..]
            let base = tokens_string(&idx.expr);
            if let Some(bound) = seed_bindings.get(&base) {
                return bound.clone();
            }
            vec![tokens_string(expr)]
        }
        Expr::Path(_) => {
            let name = tokens_string(expr);
            if let Some(bound) = seed_bindings.get(&name) {
                return bound.clone();
            }
            vec![name]
        }
        _ => vec![tokens_string(expr)],
    }
}

#[derive(Debug, Clone)]
struct IxBinding {
    is_system: bool,
    spl_prog_field: Option<String>,
    program_mutated: bool,
}

struct FnBodyVisitor<'a> {
    src: &'a str,
    lines: &'a [&'a str],
    line_starts: &'a [usize],
    account_aliases: HashMap<String, String>,
    deser_aliases: HashMap<String, String>,
    seed_bindings: HashMap<String, Vec<String>>,
    ix_bindings: HashMap<String, IxBinding>,
    arith_ops: Vec<ArithOpInfo>,
    checked_signers: BTreeSet<String>,
    checked_owners: BTreeSet<String>,
    checked_keys: BTreeSet<String>,
    checked_data_owners: BTreeSet<String>,
    checked_discriminators: BTreeSet<String>,
    checked_distinct_pairs: Vec<[String; 2]>,
    has_discriminator_guard: bool,
    writes_closed_discriminator: bool,
    has_assign_system: bool,
    has_realloc_zero: bool,
    cpi_calls: Vec<CpiCallInfo>,
    manual_lamport_zero_lines: Vec<usize>,
    mut_account_refs: BTreeSet<String>,
    raw_deser_accounts: BTreeSet<String>,
    raw_ser_accounts: BTreeSet<String>,
    create_pda_lines: Vec<usize>,
    has_find_pda: bool,
}

impl<'a> FnBodyVisitor<'a> {
    fn new(src: &'a str, lines: &'a [&'a str], line_starts: &'a [usize]) -> Self {
        Self {
            src,
            lines,
            line_starts,
            account_aliases: HashMap::new(),
            deser_aliases: HashMap::new(),
            seed_bindings: HashMap::new(),
            ix_bindings: HashMap::new(),
            arith_ops: Vec::new(),
            checked_signers: BTreeSet::new(),
            checked_owners: BTreeSet::new(),
            checked_keys: BTreeSet::new(),
            checked_data_owners: BTreeSet::new(),
            checked_discriminators: BTreeSet::new(),
            checked_distinct_pairs: Vec::new(),
            has_discriminator_guard: false,
            writes_closed_discriminator: false,
            has_assign_system: false,
            has_realloc_zero: false,
            cpi_calls: Vec::new(),
            manual_lamport_zero_lines: Vec::new(),
            mut_account_refs: BTreeSet::new(),
            raw_deser_accounts: BTreeSet::new(),
            raw_ser_accounts: BTreeSet::new(),
            create_pda_lines: Vec::new(),
            has_find_pda: false,
        }
    }

    fn pat_ident(pat: &Pat) -> Option<String> {
        match pat {
            Pat::Ident(pi) => Some(pi.ident.to_string()),
            Pat::Type(pt) => Self::pat_ident(&pt.pat),
            Pat::Reference(pr) => Self::pat_ident(&pr.pat),
            _ => None,
        }
    }

    fn analyze_guard_cond(&mut self, cond: &Expr, err_when_true: bool) {
        let cond_s = tokens_string(cond);
        if cond_s.contains("CLOSED_ACCOUNT_DISCRIMINATOR") {
            self.has_discriminator_guard = true;
        }
        match cond {
            Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => {
                let inner_s = tokens_string(&u.expr);
                if err_when_true {
                    // if !ctx.accounts.authority.is_signer { return Err(...) }
                    if inner_s.ends_with(".is_signer") {
                        if let Some(acc) = extract_ctx_account_name(&inner_s, &self.account_aliases)
                        {
                            self.checked_signers.insert(acc);
                        }
                    }
                    // if !user.discriminator / if !user.is_initialized { return Err(...) }
                    if inner_s.ends_with(".discriminator")
                        || inner_s.ends_with(".discriminant")
                        || inner_s.ends_with(".is_initialized")
                    {
                        let root = inner_s.split('.').next().unwrap_or("").trim();
                        if let Some(acc) = self.deser_aliases.get(root) {
                            self.checked_discriminators.insert(acc.clone());
                        }
                    }
                }
            }
            Expr::Binary(bin) => {
                let l = tokens_string(&bin.left);
                let r = tokens_string(&bin.right);
                let is_ne = matches!(bin.op, BinOp::Ne(_));
                let is_eq = matches!(bin.op, BinOp::Eq(_));
                // Reject-on-mismatch (`!=` when err_when_true, or `==` when !err_when_true)
                let enforces_equality = (is_ne && err_when_true) || (is_eq && !err_when_true);
                let enforces_inequality = (is_eq && err_when_true) || (is_ne && !err_when_true);

                if enforces_equality {
                    for side in [&l, &r] {
                        if side.ends_with(".owner") {
                            if let Some(acc) = extract_ctx_account_name(side, &self.account_aliases)
                            {
                                self.checked_owners.insert(acc);
                            } else {
                                let root = side
                                    .trim_start_matches('&')
                                    .trim_start_matches('*')
                                    .split('.')
                                    .next()
                                    .unwrap_or("");
                                if let Some(acc) = self.deser_aliases.get(root) {
                                    self.checked_data_owners.insert(acc.clone());
                                }
                            }
                        }
                        if side.ends_with(".authority") {
                            let root = side
                                .trim_start_matches('&')
                                .trim_start_matches('*')
                                .split('.')
                                .next()
                                .unwrap_or("");
                            if let Some(acc) = self.deser_aliases.get(root) {
                                self.checked_data_owners.insert(acc.clone());
                            }
                        }
                        if side.ends_with(".discriminant")
                            || side.ends_with(".discriminator")
                            || side.ends_with(".is_initialized")
                        {
                            let root = side
                                .trim_start_matches('&')
                                .trim_start_matches('*')
                                .split('.')
                                .next()
                                .unwrap_or("");
                            if let Some(acc) = self.deser_aliases.get(root) {
                                self.checked_discriminators.insert(acc.clone());
                            }
                        }
                        if side.ends_with(".key") || side.ends_with(".key()") {
                            let other = if side == &l { &r } else { &l };
                            if other.contains("::ID")
                                || other.contains("::id()")
                                || other.contains("program_id")
                                || other.contains("sysvar")
                            {
                                if let Some(acc) =
                                    extract_ctx_account_name(side, &self.account_aliases)
                                {
                                    self.checked_keys.insert(acc);
                                }
                            }
                        }
                    }
                }
                if enforces_inequality {
                    // if ctx.accounts.user_a.key() == ctx.accounts.user_b.key() { return Err(...) }
                    if (l.ends_with(".key()") || l.ends_with(".key"))
                        && (r.ends_with(".key()") || r.ends_with(".key"))
                    {
                        if let (Some(a), Some(b)) = (
                            extract_ctx_account_name(&l, &self.account_aliases),
                            extract_ctx_account_name(&r, &self.account_aliases),
                        ) {
                            if a != b {
                                let mut pair = [a, b];
                                pair.sort();
                                if !self.checked_distinct_pairs.contains(&pair) {
                                    self.checked_distinct_pairs.push(pair);
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                // e.g. `if user.is_initialized { return Err(...) }`
                if err_when_true
                    && (cond_s.ends_with(".is_initialized") || cond_s.ends_with(".discriminator"))
                {
                    let root = cond_s.split('.').next().unwrap_or("").trim();
                    if let Some(acc) = self.deser_aliases.get(root) {
                        self.checked_discriminators.insert(acc.clone());
                    }
                }
                if !err_when_true && cond_s.ends_with(".is_signer") {
                    if let Some(acc) = extract_ctx_account_name(&cond_s, &self.account_aliases) {
                        self.checked_signers.insert(acc);
                    }
                }
            }
        }
    }

    fn inspect_ix_expr(&self, expr: &Expr) -> IxBinding {
        let s = tokens_string(expr);
        // Unwrap reference / try (`&spl_token::instruction::transfer(...)?`)
        let clean = s.trim_start_matches('&').trim_end_matches('?').trim();
        if clean.contains("system_instruction::") {
            return IxBinding {
                is_system: true,
                spl_prog_field: None,
                program_mutated: false,
            };
        }
        if let Some(pos) = clean.find("spl_token") {
            let tail = &clean[pos..];
            if tail.contains("::instruction::") {
                if let Some(lp) = tail.find('(') {
                    let args_str = &tail[lp + 1..];
                    let first_arg = split_top_level_commas(args_str)
                        .into_iter()
                        .next()
                        .unwrap_or_default();
                    let pf = extract_ctx_account_name(&first_arg, &self.account_aliases);
                    return IxBinding {
                        is_system: false,
                        spl_prog_field: pf,
                        program_mutated: false,
                    };
                }
            }
        }
        // Check if referencing a previously bound local `let ix = ...;`
        let ident: String = clean
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if let Some(b) = self.ix_bindings.get(&ident) {
            return b.clone();
        }
        IxBinding {
            is_system: false,
            spl_prog_field: None,
            program_mutated: false,
        }
    }

    fn build_cpi_record(
        &self,
        kind: &str,
        span: Span,
        program_arg: String,
        resolved_seeds: Vec<String>,
        ix_info: Option<IxBinding>,
    ) -> CpiCallInfo {
        let line = span.start().line;
        let snippet = slice_span(self.src, self.line_starts, span);
        let snippet_trimmed = if snippet.len() > 260 {
            snippet[..260].to_string()
        } else if snippet.is_empty() {
            raw_line_at(self.lines, line)
        } else {
            snippet
        };
        let (inline_spl_program_field, is_system_ix, ix_program_mutated) = match ix_info {
            Some(b) => (b.spl_prog_field, b.is_system, b.program_mutated),
            None => (None, false, false),
        };
        CpiCallInfo {
            kind: kind.to_string(),
            line,
            snippet: snippet_trimmed,
            program_arg,
            resolved_seeds,
            inline_spl_program_field,
            is_system_ix,
            ix_program_mutated,
        }
    }
}

impl<'a, 'ast> Visit<'ast> for FnBodyVisitor<'a> {
    fn visit_local(&mut self, local: &'ast Local) {
        if let (Some(var_name), Some(init)) = (Self::pat_ident(&local.pat), &local.init) {
            let rhs_s = tokens_string(&init.expr);
            // Track raw deserialization: try_from_slice / unpack on ctx.accounts.<f>.data
            if (rhs_s.contains("try_from_slice(") || rhs_s.contains("::unpack("))
                && rhs_s.contains(".data")
            {
                if let Some(acc) = extract_ctx_account_name(&rhs_s, &self.account_aliases) {
                    self.deser_aliases.insert(var_name.clone(), acc.clone());
                    self.raw_deser_accounts.insert(acc);
                }
            }
            // Track simple account aliases: `let vault = &mut ctx.accounts.vault;`
            if rhs_s.contains("ctx.accounts.") {
                let after = rhs_s.split("ctx.accounts.").nth(1).unwrap_or("");
                let rest_ident: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                let tail = &after[rest_ident.len()..];
                if !rest_ident.is_empty()
                    && (tail.is_empty()
                        || tail == ".to_account_info()"
                        || tail == ".as_ref()"
                        || tail == ".clone()")
                {
                    self.account_aliases.insert(var_name.clone(), rest_ident);
                }
            }
            // Track seed bindings: `let seeds = &[...];` / `let signer_seeds = &[&seeds[..]];`
            let vl = var_name.to_lowercase();
            if vl.contains("seed") || vl.contains("signer") {
                let flat = flatten_array_expr(&init.expr, &self.seed_bindings);
                if !flat.is_empty() {
                    self.seed_bindings.insert(var_name.clone(), flat);
                }
            }
            // Track instruction builder bindings (`let ix = spl_token::instruction::...` / `system_instruction::...`)
            let ix_b = self.inspect_ix_expr(&init.expr);
            if ix_b.is_system || ix_b.spl_prog_field.is_some() {
                self.ix_bindings.insert(var_name, ix_b);
            }
        }
        visit::visit_local(self, local);
    }

    fn visit_expr_reference(&mut self, r: &'ast ExprReference) {
        if r.mutability.is_some() {
            let inner = tokens_string(&r.expr);
            if inner.starts_with("ctx.accounts.") {
                if let Some(acc) = extract_ctx_account_name(&inner, &self.account_aliases) {
                    self.mut_account_refs.insert(acc);
                }
            }
        }
        visit::visit_expr_reference(self, r);
    }

    fn visit_expr_assign(&mut self, assign: &'ast ExprAssign) {
        let lhs_s = tokens_string(&assign.left);
        let rhs_s = tokens_string(&assign.right);
        // Manual lamport zeroing: `**account.lamports.borrow_mut() = 0`
        if lhs_s.contains("lamports.borrow_mut()") && rhs_s.trim() == "0" {
            self.manual_lamport_zero_lines
                .push(assign.span().start().line);
        }
        // Track `ix.program_id = ...` mutation
        if let Some(base) = lhs_s.strip_suffix(".program_id") {
            let ident = base.trim();
            if let Some(b) = self.ix_bindings.get_mut(ident) {
                b.program_mutated = true;
            }
        }
        // Track direct mutation `ctx.accounts.<f>.<field> = ...`
        if lhs_s.starts_with("ctx.accounts.") {
            if let Some(acc) = extract_ctx_account_name(&lhs_s, &self.account_aliases) {
                self.mut_account_refs.insert(acc);
            }
        }
        visit::visit_expr_assign(self, assign);
    }

    fn visit_expr_binary(&mut self, bin: &'ast ExprBinary) {
        let op_str = match bin.op {
            BinOp::Add(_) => Some("+"),
            BinOp::Sub(_) => Some("-"),
            BinOp::Mul(_) => Some("*"),
            BinOp::AddAssign(_) => Some("+="),
            BinOp::SubAssign(_) => Some("-="),
            BinOp::MulAssign(_) => Some("*="),
            _ => None,
        };
        if let Some(op) = op_str {
            let line = bin.span().start().line;
            let lhs = tokens_string(&bin.left);
            let rhs = tokens_string(&bin.right);
            let expr = tokens_string(bin);
            self.arith_ops.push(ArithOpInfo {
                line,
                op: op.to_string(),
                lhs,
                rhs,
                expr,
            });
        }
        visit::visit_expr_binary(self, bin);
    }

    fn visit_expr_if(&mut self, expr_if: &'ast ExprIf) {
        if block_returns_err(&expr_if.then_branch) {
            self.analyze_guard_cond(&expr_if.cond, true);
        } else if let Some((_, else_expr)) = &expr_if.else_branch {
            if expr_returns_err(else_expr) {
                self.analyze_guard_cond(&expr_if.cond, false);
            }
        }
        visit::visit_expr_if(self, expr_if);
    }

    fn visit_expr_macro(&mut self, em: &'ast ExprMacro) {
        let mac_name = em
            .mac
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        let body = normalize_rust_tokens(&em.mac.tokens.to_string());
        if body.contains("CLOSED_ACCOUNT_DISCRIMINATOR") {
            self.has_discriminator_guard = true;
        }
        if matches!(
            mac_name.as_str(),
            "require"
                | "require_eq"
                | "require_neq"
                | "require_keys_eq"
                | "require_keys_neq"
                | "assert"
                | "assert_eq"
                | "assert_ne"
        ) {
            let args = split_top_level_commas(&body);
            if mac_name == "require" || mac_name == "assert" {
                if let Some(cond_txt) = args.first() {
                    if cond_txt.ends_with(".is_signer") {
                        if let Some(acc) =
                            extract_ctx_account_name(cond_txt, &self.account_aliases)
                        {
                            self.checked_signers.insert(acc);
                        }
                    }
                    if cond_txt.contains(".owner==") || cond_txt.contains(".owner ==") {
                        if let Some(acc) =
                            extract_ctx_account_name(cond_txt, &self.account_aliases)
                        {
                            self.checked_owners.insert(acc);
                        }
                    }
                    if cond_txt.contains("!=") && cond_txt.contains(".key") {
                        let parts: Vec<&str> = cond_txt.split("!=").collect();
                        if parts.len() == 2 {
                            if let (Some(a), Some(b)) = (
                                extract_ctx_account_name(parts[0], &self.account_aliases),
                                extract_ctx_account_name(parts[1], &self.account_aliases),
                            ) {
                                if a != b {
                                    let mut pair = [a, b];
                                    pair.sort();
                                    if !self.checked_distinct_pairs.contains(&pair) {
                                        self.checked_distinct_pairs.push(pair);
                                    }
                                }
                            }
                        }
                    }
                }
            } else if matches!(
                mac_name.as_str(),
                "require_eq" | "require_keys_eq" | "assert_eq"
            ) && args.len() >= 2
            {
                let a = &args[0];
                let b = &args[1];
                for (side, other) in [(a, b), (b, a)] {
                    if side.ends_with(".key()") || side.ends_with(".key") {
                        if other.contains("::ID")
                            || other.contains("::id()")
                            || other.contains("sysvar")
                            || other.contains("program_id")
                        {
                            if let Some(acc) =
                                extract_ctx_account_name(side, &self.account_aliases)
                            {
                                self.checked_keys.insert(acc);
                            }
                        }
                    }
                    if side.ends_with(".owner") {
                        if let Some(acc) = extract_ctx_account_name(side, &self.account_aliases) {
                            self.checked_owners.insert(acc);
                        }
                    }
                }
            } else if matches!(
                mac_name.as_str(),
                "require_neq" | "require_keys_neq" | "assert_ne"
            ) && args.len() >= 2
            {
                if let (Some(a), Some(b)) = (
                    extract_ctx_account_name(&args[0], &self.account_aliases),
                    extract_ctx_account_name(&args[1], &self.account_aliases),
                ) {
                    if a != b {
                        let mut pair = [a, b];
                        pair.sort();
                        if !self.checked_distinct_pairs.contains(&pair) {
                            self.checked_distinct_pairs.push(pair);
                        }
                    }
                }
            }
        }
        visit::visit_expr_macro(self, em);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        let func_s = tokens_string(&call.func);
        let tail = func_s.rsplit("::").next().unwrap_or(&func_s);
        let line = call.span().start().line;

        if tail == "create_program_address" {
            self.create_pda_lines.push(line);
        } else if tail == "find_program_address" {
            self.has_find_pda = true;
        } else if tail == "invoke_signed" {
            let ix_info = call.args.first().map(|e| self.inspect_ix_expr(e));
            let resolved_seeds = call
                .args
                .iter()
                .nth(2)
                .map(|e| flatten_array_expr(e, &self.seed_bindings))
                .unwrap_or_default();
            let prog_arg = call.args.first().map(tokens_string).unwrap_or_default();
            self.cpi_calls.push(self.build_cpi_record(
                "invoke_signed",
                call.span(),
                prog_arg,
                resolved_seeds,
                ix_info,
            ));
        } else if tail == "invoke" {
            let ix_info = call.args.first().map(|e| self.inspect_ix_expr(e));
            let prog_arg = call.args.first().map(tokens_string).unwrap_or_default();
            self.cpi_calls.push(self.build_cpi_record(
                "invoke",
                call.span(),
                prog_arg,
                Vec::new(),
                ix_info,
            ));
        } else if func_s.ends_with("CpiContext::new_with_signer") {
            let prog_arg = call.args.first().map(tokens_string).unwrap_or_default();
            let resolved_seeds = call
                .args
                .iter()
                .nth(2)
                .map(|e| flatten_array_expr(e, &self.seed_bindings))
                .unwrap_or_default();
            self.cpi_calls.push(self.build_cpi_record(
                "CpiContext::new_with_signer",
                call.span(),
                prog_arg,
                resolved_seeds,
                None,
            ));
        } else if func_s.ends_with("CpiContext::new") {
            let prog_arg = call.args.first().map(tokens_string).unwrap_or_default();
            self.cpi_calls.push(self.build_cpi_record(
                "CpiContext::new",
                call.span(),
                prog_arg,
                Vec::new(),
                None,
            ));
        } else if matches!(
            tail,
            "transfer_checked"
                | "transfer"
                | "mint_to"
                | "mint_to_checked"
                | "burn"
                | "set_authority"
                | "set_transfer_hook"
                | "initialize_transfer_hook"
                | "initialize_permanent_delegate"
                | "transfer_checked_with_fee"
        ) {
            let prog_arg = call.args.first().map(tokens_string).unwrap_or_default();
            self.cpi_calls.push(self.build_cpi_record(
                tail,
                call.span(),
                prog_arg,
                Vec::new(),
                None,
            ));
        }

        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, mc: &'ast ExprMethodCall) {
        let mname = mc.method.to_string();
        let recv_s = tokens_string(&mc.receiver);
        let args_s: Vec<String> = mc.args.iter().map(tokens_string).collect();
        let args_joined = args_s.join(", ");

        if mname == "with_signer" {
            let resolved_seeds = mc
                .args
                .first()
                .map(|e| flatten_array_expr(e, &self.seed_bindings))
                .unwrap_or_default();
            self.cpi_calls.push(self.build_cpi_record(
                "with_signer",
                mc.span(),
                recv_s.clone(),
                resolved_seeds,
                None,
            ));
        } else if mname == "assign" && args_joined.contains("system_program") {
            self.has_assign_system = true;
        } else if mname == "realloc" {
            if args_s.first().map(|a| a.trim() == "0").unwrap_or(false) {
                self.has_realloc_zero = true;
            }
        } else if (mname == "write_all" || mname == "copy_from_slice")
            && args_joined.contains("CLOSED_ACCOUNT_DISCRIMINATOR")
        {
            self.writes_closed_discriminator = true;
        } else if mname == "try_borrow_mut_data" {
            if let Some(acc) = extract_ctx_account_name(&recv_s, &self.account_aliases) {
                self.raw_ser_accounts.insert(acc);
            }
        } else if mname == "serialize" {
            if let Some(acc) = self.deser_aliases.get(recv_s.trim()) {
                self.raw_ser_accounts.insert(acc.clone());
            }
        }

        visit::visit_expr_method_call(self, mc);
    }
}

struct FileAstVisitor<'a> {
    src: &'a str,
    lines: &'a [&'a str],
    line_starts: &'a [usize],
    in_program_mod: bool,
    current_impl: Option<String>,
    accounts_structs: Vec<AccountStructInfo>,
    state_structs: Vec<StateStructInfo>,
    functions: Vec<FunctionInfo>,
    all_cpi_calls: Vec<CpiCallInfo>,
    pda_seeds: Vec<PdaSeedInfo>,
}

impl<'a> FileAstVisitor<'a> {
    fn new(src: &'a str, lines: &'a [&'a str], line_starts: &'a [usize]) -> Self {
        Self {
            src,
            lines,
            line_starts,
            in_program_mod: false,
            current_impl: None,
            accounts_structs: Vec::new(),
            state_structs: Vec::new(),
            functions: Vec::new(),
            all_cpi_calls: Vec::new(),
            pda_seeds: Vec::new(),
        }
    }

    fn process_fn(
        &mut self,
        vis: &Visibility,
        sig: &syn::Signature,
        block: &Block,
        span: Span,
    ) {
        let name = sig.ident.to_string();
        let is_pub = matches!(vis, Visibility::Public(_) | Visibility::Restricted(_));
        let start_line = span.start().line;
        let end_line = block.brace_token.span.close().end().line;

        let mut params = Vec::new();
        let mut context_struct = None;
        for arg in &sig.inputs {
            match arg {
                syn::FnArg::Receiver(r) => {
                    params.push(FnParamInfo {
                        name: tokens_string(r),
                        ty: String::new(),
                    });
                }
                syn::FnArg::Typed(pt) => {
                    let pname = FnBodyVisitor::pat_ident(&pt.pat)
                        .unwrap_or_else(|| tokens_string(&pt.pat));
                    let pty = tokens_string(&pt.ty);
                    if context_struct.is_none() {
                        context_struct = extract_context_struct_from_ty(&pty);
                    }
                    params.push(FnParamInfo {
                        name: pname,
                        ty: pty,
                    });
                }
            }
        }

        let mut body_v = FnBodyVisitor::new(self.src, self.lines, self.line_starts);
        for stmt in &block.stmts {
            // Also catch bare expression statements and locals cleanly
            match stmt {
                Stmt::Local(l) => body_v.visit_local(l),
                Stmt::Expr(e, _) => body_v.visit_expr(e),
                Stmt::Macro(m) => {
                    // Stmt::Macro (e.g. `require_eq!(...);` as a statement!)
                    let em = ExprMacro {
                        attrs: m.attrs.clone(),
                        mac: m.mac.clone(),
                    };
                    body_v.visit_expr_macro(&em);
                }
                Stmt::Item(it) => body_v.visit_item(it),
            }
        }

        let imperative_checks = ImperativeChecksInfo {
            checked_signers: body_v.checked_signers.into_iter().collect(),
            checked_owners: body_v.checked_owners.into_iter().collect(),
            checked_keys: body_v.checked_keys.into_iter().collect(),
            checked_data_owners: body_v.checked_data_owners.into_iter().collect(),
            checked_discriminators: body_v.checked_discriminators.into_iter().collect(),
            checked_distinct_pairs: body_v.checked_distinct_pairs,
            has_discriminator_guard: body_v.has_discriminator_guard,
            writes_closed_discriminator: body_v.writes_closed_discriminator,
            has_modern_close: body_v.has_assign_system && body_v.has_realloc_zero,
        };

        self.all_cpi_calls.extend(body_v.cpi_calls.clone());

        self.functions.push(FunctionInfo {
            name,
            is_pub,
            impl_target: self.current_impl.clone(),
            in_program_mod: self.in_program_mod,
            context_struct,
            params,
            start_line,
            end_line,
            arith_ops: body_v.arith_ops,
            imperative_checks,
            cpi_calls: body_v.cpi_calls,
            manual_lamport_zero_lines: body_v.manual_lamport_zero_lines,
            mut_account_refs: body_v.mut_account_refs.into_iter().collect(),
            raw_deser_accounts: body_v.raw_deser_accounts.into_iter().collect(),
            raw_ser_accounts: body_v.raw_ser_accounts.into_iter().collect(),
            create_pda_lines: body_v.create_pda_lines,
            has_find_pda: body_v.has_find_pda,
        });
    }
}

impl<'a, 'ast> Visit<'ast> for FileAstVisitor<'a> {
    fn visit_item_mod(&mut self, i: &'ast ItemMod) {
        let prev = self.in_program_mod;
        if has_program_attr(&i.attrs) {
            self.in_program_mod = true;
        }
        visit::visit_item_mod(self, i);
        self.in_program_mod = prev;
    }

    fn visit_item_impl(&mut self, i: &'ast ItemImpl) {
        let prev = self.current_impl.clone();
        self.current_impl = Some(tokens_string(&i.self_ty));
        visit::visit_item_impl(self, i);
        self.current_impl = prev;
    }

    fn visit_item_fn(&mut self, i: &'ast ItemFn) {
        let span = match &i.vis {
            Visibility::Inherited => i.sig.span(),
            _ => i.vis.span(),
        };
        self.process_fn(&i.vis, &i.sig, &i.block, span);
        // Recurse for nested items if any
        visit::visit_item_fn(self, i);
    }

    fn visit_impl_item_fn(&mut self, i: &'ast ImplItemFn) {
        let span = match &i.vis {
            Visibility::Inherited => i.sig.span(),
            _ => i.vis.span(),
        };
        self.process_fn(&i.vis, &i.sig, &i.block, span);
        visit::visit_impl_item_fn(self, i);
    }

    fn visit_item_struct(&mut self, i: &'ast ItemStruct) {
        let sname = i.ident.to_string();
        let sline = i.struct_token.span.start().line;
        let send_line = i.span().end().line;

        if has_derive_accounts(&i.attrs) {
            let mut fields = Vec::new();
            if let Fields::Named(named) = &i.fields {
                for f in &named.named {
                    let fname = f
                        .ident
                        .as_ref()
                        .map(|id| id.to_string())
                        .unwrap_or_default();
                    let fline = f
                        .ident
                        .as_ref()
                        .map(|id| id.span().start().line)
                        .unwrap_or_else(|| f.span().start().line);
                    let attr_start_line = f
                        .attrs
                        .iter()
                        .filter(|a| !a.path().is_ident("doc"))
                        .map(|a| a.span().start().line)
                        .min()
                        .unwrap_or(fline);
                    let fty = tokens_string(&f.ty);
                    let has_check = has_check_doc_attr(&f.attrs);
                    let acc_attrs = extract_account_attrs(&f.attrs, self.src, self.line_starts);
                    let has_bump = acc_attrs.iter().any(|a| {
                        a.flags.iter().any(|fl| {
                            fl.split('@')
                                .next()
                                .unwrap_or("")
                                .trim()
                                .eq_ignore_ascii_case("bump")
                        }) || a.kv.keys().any(|k| k.eq_ignore_ascii_case("bump"))
                    });
                    for a in &acc_attrs {
                        if let Some(seeds_val) = a.kv.get("seeds") {
                            self.pda_seeds.push(PdaSeedInfo {
                                seeds: seeds_val.clone(),
                                line: fline,
                                has_bump,
                                struct_name: sname.clone(),
                                field_name: fname.clone(),
                            });
                        }
                    }
                    fields.push(AccountFieldInfo {
                        name: fname,
                        ty: fty,
                        line: fline,
                        attr_start_line,
                        has_check_comment: has_check,
                        raw: raw_line_at(self.lines, fline),
                        attrs: acc_attrs,
                    });
                }
            }
            self.accounts_structs.push(AccountStructInfo {
                name: sname,
                line: sline,
                end_line: send_line,
                fields,
            });
        } else {
            let is_anchor_acc = i.attrs.iter().any(|a| {
                a.path().is_ident("account") && matches!(a.meta, Meta::Path(_))
            });
            let is_borsh = i.attrs.iter().any(|a| {
                a.path().is_ident("derive") && tokens_string(a).contains("BorshDeserialize")
            });
            if is_anchor_acc || is_borsh {
                let mut sfields = Vec::new();
                if let Fields::Named(named) = &i.fields {
                    for f in &named.named {
                        if let Some(id) = &f.ident {
                            sfields.push(StateFieldInfo {
                                name: id.to_string(),
                                ty: tokens_string(&f.ty),
                            });
                        }
                    }
                }
                self.state_structs.push(StateStructInfo {
                    name: sname,
                    line: sline,
                    is_anchor_account: is_anchor_acc,
                    fields: sfields,
                });
            }
        }
        visit::visit_item_struct(self, i);
    }
}

fn parse_rust_source(filename: &str, src: &str) -> ParsedFile {
    let lines: Vec<&str> = src.lines().collect();
    let line_starts = build_line_starts(src);
    match syn::parse_file(src) {
        Ok(file) => {
            let mut v = FileAstVisitor::new(src, &lines, &line_starts);
            v.visit_file(&file);
            // Deduplicate and sort CPI calls by (line, kind)
            v.all_cpi_calls
                .sort_by(|a, b| a.line.cmp(&b.line).then(a.kind.cmp(&b.kind)));
            let mut seen = BTreeSet::new();
            let mut uniq_cpi = Vec::new();
            for c in v.all_cpi_calls {
                if seen.insert((c.line, c.kind.clone())) {
                    uniq_cpi.push(c);
                }
            }
            ParsedFile {
                filename: filename.to_string(),
                engine: "rust-syn-ast-2.0".to_string(),
                parse_ok: true,
                parse_error: None,
                accounts_structs: v.accounts_structs,
                state_structs: v.state_structs,
                functions: v.functions,
                cpi_calls: uniq_cpi,
                pda_seeds: v.pda_seeds,
            }
        }
        Err(err) => ParsedFile {
            filename: filename.to_string(),
            engine: "rust-syn-ast-2.0".to_string(),
            parse_ok: false,
            parse_error: Some(err.to_string()),
            accounts_structs: Vec::new(),
            state_structs: Vec::new(),
            functions: Vec::new(),
            cpi_calls: Vec::new(),
            pda_seeds: Vec::new(),
        },
    }
}

fn parse_directory(dir: &Path) -> BTreeMap<String, ParsedFile> {
    let mut results = BTreeMap::new();
    if dir.is_file() {
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "lib.rs".to_string());
        if let Ok(src) = fs::read_to_string(dir) {
            results.insert(name.clone(), parse_rust_source(&name, &src));
        }
        return results;
    }
    for entry in WalkDir::new(dir).into_iter().filter_entry(|e| {
        let name = e.file_name().to_string_lossy();
        !matches!(name.as_ref(), "target" | ".git" | "node_modules")
    }) {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let rel = path
            .strip_prefix(dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if let Ok(src) = fs::read_to_string(path) {
            results.insert(rel.clone(), parse_rust_source(&rel, &src));
        }
    }
    results
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage:\n  solguard-ast version\n  solguard-ast parse-file <path>\n  solguard-ast parse-stdin [filename]\n  solguard-ast parse-dir <dir>\n  solguard-ast parse-batch   (reads JSON map {{filename: source}} from stdin)");
        std::process::exit(2);
    }

    match args[1].as_str() {
        "version" | "--version" | "-V" => {
            println!("solguard-ast 2.0.0 (syn 2.0.60)");
        }
        "parse-file" => {
            if args.len() < 3 {
                eprintln!("Missing file path");
                std::process::exit(2);
            }
            let path = Path::new(&args[2]);
            let src = fs::read_to_string(path).unwrap_or_else(|e| {
                eprintln!("Failed to read {}: {}", path.display(), e);
                std::process::exit(1);
            });
            let fname = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| args[2].clone());
            let parsed = parse_rust_source(&fname, &src);
            println!("{}", serde_json::to_string(&parsed).unwrap());
        }
        "parse-stdin" => {
            let fname = args.get(2).cloned().unwrap_or_else(|| "lib.rs".to_string());
            let mut src = String::new();
            io::stdin().read_to_string(&mut src).unwrap();
            let parsed = parse_rust_source(&fname, &src);
            println!("{}", serde_json::to_string(&parsed).unwrap());
        }
        "parse-dir" => {
            if args.len() < 3 {
                eprintln!("Missing directory path");
                std::process::exit(2);
            }
            let results = parse_directory(Path::new(&args[2]));
            println!("{}", serde_json::to_string(&results).unwrap());
        }
        "parse-batch" => {
            let mut raw = String::new();
            io::stdin().read_to_string(&mut raw).unwrap();
            let files: BTreeMap<String, String> = serde_json::from_str(&raw).unwrap_or_else(|e| {
                eprintln!("Invalid JSON batch input: {}", e);
                std::process::exit(1);
            });
            let mut results = BTreeMap::new();
            for (fname, src) in files {
                results.insert(fname.clone(), parse_rust_source(&fname, &src));
            }
            println!("{}", serde_json::to_string(&results).unwrap());
        }
        other => {
            eprintln!("Unknown subcommand: {}", other);
            std::process::exit(2);
        }
    }
}
