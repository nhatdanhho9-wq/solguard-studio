use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;
use std::collections::{BTreeMap, HashMap, HashSet};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, BinOp, Expr, ExprAssign, ExprBinary, ExprCall, ExprField, ExprMacro, ExprMethodCall,
    ExprPath, ExprReference, ExprStruct, Field, FnArg, GenericArgument, ImplItemFn, ItemFn,
    ItemMod, ItemStruct, Local, Pat, PathArguments, Type, UnOp,
};

#[derive(Debug, Clone)]
pub enum ConstraintNode {
    And(Vec<ConstraintNode>),
    Or(Vec<ConstraintNode>),
    KeyPairs(Vec<(String, String)>),
    Empty,
}

#[derive(Debug, Clone)]
pub struct ParsedAddressRef {
    pub root: String,
    pub is_key_expr: bool,
}

#[derive(Debug, Clone)]
pub struct ParsedAccountAttr {
    pub flags: Vec<String>,
    pub kv: BTreeMap<String, String>,
    pub kv_expr_idents: BTreeMap<String, Vec<String>>,
    pub has_ones: Vec<String>,
    pub address_refs: Vec<ParsedAddressRef>,
    pub constraint_nodes: Vec<ConstraintNode>,
    pub equality_pairs: Vec<(String, String)>,
    // Directed pairs (state root, account whose key must match).
    pub key_bindings: Vec<(String, String)>,
    pub inequality_pairs: Vec<(String, String)>,
    pub raw: String,
}

#[derive(Debug, Clone)]
pub struct ParsedField {
    pub name: String,
    pub ty: String,
    pub account_inner_ty: Option<String>,
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub attr_start_line: usize,
    pub raw: String,
    pub has_check_comment: bool,
    pub attrs: Vec<ParsedAccountAttr>,
}

#[derive(Debug, Clone)]
pub struct ParsedAccountsStruct {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub fields: Vec<ParsedField>,
}

#[derive(Debug, Clone)]
pub struct ParsedStateStruct {
    pub name: String,
    pub file: String,
    pub fields: Vec<(String, String)>,
    pub has_pubkey_field: bool,
    pub has_authority_like_field: bool,
}

#[derive(Debug, Clone)]
pub struct ParsedParam {
    pub name: String,
    pub ty: String,
    pub is_ref: bool,
}

#[derive(Debug, Clone)]
pub struct ArithEvent {
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub op: String,
    pub is_assign: bool,
    pub lhs_idents: Vec<String>,
    pub rhs_idents: Vec<String>,
    pub expr_str: String,
}

#[derive(Debug, Clone)]
pub struct InvokeEvent {
    pub kind: String, // "invoke" or "invoke_signed"
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub ix_var: Option<String>,
    pub raw_args: String,
    pub arg_idents: Vec<String>,
    pub arg_ctx_fields: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CpiSignerEvent {
    pub kind: String, // "CpiContext::new_with_signer", "with_signer", "invoke_signed"
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub first_arg_str: String,
    pub first_arg_ctx_fields: Vec<String>,
    pub first_arg_first_ident: Option<String>,
    pub seeds_arg_str: String,
    pub seeds_idents: Vec<String>,
    pub seeds_ctx_account_fields: Vec<(String, Option<String>)>, // (acct, subfield)
    pub full_call_str: String,
}

#[derive(Debug, Clone)]
pub struct T2022ExtEvent {
    pub ext_kind: String, // "TransferHook" or "PermanentDelegate"
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone)]
pub struct T2022CpiEvent {
    pub fn_name: String,
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub is_explicit_t2022: bool,
}

#[derive(Debug, Clone)]
pub struct PdaCreateEvent {
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone)]
pub struct ManualCloseEvent {
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone)]
pub struct ManualInitEvent {
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub account_field: String,
}

#[derive(Debug, Clone)]
pub struct ParsedFunction {
    pub name: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub is_program_instruction: bool,
    pub context_struct: Option<String>,
    pub params: Vec<ParsedParam>,
    pub body_text: String,
    pub has_find_program_address: bool,
    pub has_cpi_context_new: bool,
    pub has_closed_discriminator: bool,
    pub has_closed_discriminator_check: bool,
    pub has_modern_assign: bool,
    pub has_modern_realloc_zero: bool,
    pub has_is_initialized_guard: bool,
    pub validation_lines: Vec<usize>,
    pub sysvar_checked_names: HashSet<String>,
    pub inequality_pairs: Vec<(String, String)>,
    pub mut_borrowed_ctx_fields: HashSet<String>,
    pub let_bindings: HashMap<String, Vec<LetBindingInfo>>,
    pub mutated_program_id_vars: HashMap<String, Vec<usize>>,
    pub seed_var_defs: HashMap<String, SeedDefInfo>,
    pub arith_events: Vec<ArithEvent>,
    pub invoke_events: Vec<InvokeEvent>,
    pub cpi_signer_events: Vec<CpiSignerEvent>,
    pub t2022_ext_events: Vec<T2022ExtEvent>,
    pub t2022_cpi_events: Vec<T2022CpiEvent>,
    pub pda_create_events: Vec<PdaCreateEvent>,
    pub manual_close_events: Vec<ManualCloseEvent>,
    pub manual_init_events: Vec<ManualInitEvent>,
    pub cpi_call_names: Vec<String>,
    pub has_t2022_mention: bool,
}

#[derive(Debug, Clone)]
pub struct LetBindingInfo {
    pub line: usize,
    pub rhs_str: String,
    pub is_system_instruction: bool,
    pub spl_token_first_arg_ctx_field: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SeedDefInfo {
    pub raw_str: String,
    pub idents: Vec<String>,
    pub ctx_account_fields: Vec<(String, Option<String>)>,
}

#[derive(Debug, Clone)]
pub struct ParsedFile {
    pub filename: String,
    pub lines: Vec<String>,
    pub accounts_structs: Vec<ParsedAccountsStruct>,
    pub state_structs: Vec<ParsedStateStruct>,
    pub functions: Vec<ParsedFunction>,
    pub parse_warning: Option<String>,
}

pub fn compact_tokens(ts: &TokenStream) -> String {
    let raw = ts.to_string();
    normalize_rust_type_str(&raw)
}

pub fn normalize_rust_type_str(s: &str) -> String {
    let mut out = s.to_string();
    for (from, to) in [
        (" < ", "<"),
        (" <", "<"),
        ("< ", "<"),
        (" >", ">"),
        ("> ", ">"),
        (" , ", ", "),
        (" ,", ","),
        (" :: ", "::"),
        (":: ", "::"),
        (" ::", "::"),
        ("' ", "'"),
        ("& ", "&"),
        (" . ", "."),
        (" .", "."),
        (". ", "."),
        (" ( ", "("),
        (" (", "("),
        ("( ", "("),
        (" )", ")"),
        (" [ ", "["),
        ("[ ", "["),
        (" ]", "]"),
    ] {
        while out.contains(from) {
            out = out.replace(from, to);
        }
    }
    // Restore common spacing after `&mut`
    out = out.replace("&mut", "&mut ");
    while out.contains("&mut  ") {
        out = out.replace("&mut  ", "&mut ");
    }
    out.trim().to_string()
}

fn has_attr_name(attrs: &[Attribute], name: &str) -> bool {
    attrs.iter().any(|a| a.path().is_ident(name))
}

fn is_cfg_test(attrs: &[Attribute]) -> bool {
    for a in attrs {
        if a.path().is_ident("test") {
            return true;
        }
        if a.path().is_ident("cfg") {
            if let syn::Meta::List(ref list) = a.meta {
                let s = list.tokens.to_string();
                if s.split(|c: char| !c.is_alphanumeric() && c != '_').any(|t| t == "test") {
                    return true;
                }
            }
        }
    }
    false
}

fn has_derive(attrs: &[Attribute], target: &str) -> bool {
    for a in attrs {
        if a.path().is_ident("derive") {
            if let syn::Meta::List(ref list) = a.meta {
                let s = list.tokens.to_string();
                if s.split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(|t| t == target)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn field_has_check_doc(attrs: &[Attribute]) -> bool {
    for a in attrs {
        if a.path().is_ident("doc") {
            if let syn::Meta::NameValue(ref nv) = a.meta {
                if let Expr::Lit(ref el) = nv.value {
                    if let syn::Lit::Str(ref lit_str) = el.lit {
                        let val = lit_str.value();
                        if val.contains("CHECK:") || val.contains("CHECK ") || val.trim() == "CHECK" {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn split_top_level_commas(ts: TokenStream) -> Vec<Vec<TokenTree>> {
    let mut parts: Vec<Vec<TokenTree>> = Vec::new();
    let mut cur: Vec<TokenTree> = Vec::new();
    for tt in ts {
        if let TokenTree::Punct(ref p) = tt {
            if p.as_char() == ',' {
                if !cur.is_empty() {
                    parts.push(std::mem::take(&mut cur));
                }
                continue;
            }
        }
        cur.push(tt);
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

fn strip_at_error(tokens: &[TokenTree]) -> Vec<TokenTree> {
    let mut out = Vec::new();
    for tt in tokens {
        if let TokenTree::Punct(ref p) = tt {
            if p.as_char() == '@' {
                break;
            }
        }
        out.push(tt.clone());
    }
    out
}

fn find_top_level_single_eq(tokens: &[TokenTree]) -> Option<usize> {
    let mut i = 0;
    while i < tokens.len() {
        if let TokenTree::Punct(ref p) = tokens[i] {
            if p.as_char() == '=' {
                // Ensure it is not ==, !=, <=, >=, =>
                let prev_op = i > 0
                    && matches!(
                        &tokens[i - 1],
                        TokenTree::Punct(pp) if matches!(pp.as_char(), '=' | '!' | '<' | '>')
                    );
                let next_op = i + 1 < tokens.len()
                    && matches!(
                        &tokens[i + 1],
                        TokenTree::Punct(np) if matches!(np.as_char(), '=' | '>')
                    );
                if !prev_op && !next_op {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

struct ExprIdentCollector {
    idents: Vec<String>,
    ctx_account_fields: Vec<(String, Option<String>)>,
}

impl ExprIdentCollector {
    fn new() -> Self {
        Self {
            idents: Vec::new(),
            ctx_account_fields: Vec::new(),
        }
    }
}

impl<'ast> Visit<'ast> for ExprIdentCollector {
    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        if let Some(first) = node.path.segments.first() {
            self.idents.push(first.ident.to_string());
        }
        if let Some(last) = node.path.segments.last() {
            let l = last.ident.to_string();
            if self.idents.last().map(|x| x != &l).unwrap_or(true) {
                self.idents.push(l);
            }
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast ExprField) {
        if let Some((acct, sub)) = extract_ctx_account_access(&Expr::Field(node.clone())) {
            self.ctx_account_fields.push((acct, sub));
        }
        visit::visit_expr_field(self, node);
        if let syn::Member::Named(ref id) = node.member {
            self.idents.push(id.to_string());
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let m = node.method.to_string();
        if m == "key" {
            self.idents.push(m);
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn collect_expr_idents(expr: &Expr) -> (Vec<String>, Vec<(String, Option<String>)>) {
    let mut c = ExprIdentCollector::new();
    c.visit_expr(expr);
    (c.idents, c.ctx_account_fields)
}

fn collect_token_idents_no_literals(ts: &TokenStream) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(ts: TokenStream, out: &mut Vec<String>) {
        for tt in ts {
            match tt {
                TokenTree::Ident(id) => out.push(id.to_string()),
                TokenTree::Group(g) => walk(g.stream(), out),
                _ => {}
            }
        }
    }
    walk(ts.clone(), &mut out);
    out
}

pub fn extract_path_root_from_expr(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Paren(p) => extract_path_root_from_expr(&p.expr),
        Expr::Group(g) => extract_path_root_from_expr(&g.expr),
        Expr::Reference(r) => extract_path_root_from_expr(&r.expr),
        Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => extract_path_root_from_expr(&u.expr),
        Expr::Path(p) => {
            if p.path.segments.len() == 1 {
                Some(p.path.segments[0].ident.to_string())
            } else {
                p.path.segments.first().map(|s| s.ident.to_string())
            }
        }
        Expr::Field(f) => {
            // Handle ctx.accounts.foo.bar -> foo, otherwise foo.bar -> foo
            if let Some((acct, _)) = extract_ctx_account_access(expr) {
                return Some(acct);
            }
            extract_path_root_from_expr(&f.base)
        }
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            if matches!(
                m.as_str(),
                "key" | "as_ref" | "as_mut" | "to_account_info" | "clone" | "unwrap" | "as_bytes" | "deref" | "deref_mut"
            ) {
                extract_path_root_from_expr(&mc.receiver)
            } else {
                None
            }
        }
        Expr::Call(c) => {
            // Some(x) -> x
            if let Expr::Path(ref p) = *c.func {
                if p.path.segments.last().map(|s| s.ident == "Some").unwrap_or(false)
                    && c.args.len() == 1
                {
                    return extract_path_root_from_expr(&c.args[0]);
                }
            }
            None
        }
        _ => None,
    }
}

fn extract_equality_and_inequality_from_expr(
    expr: &Expr,
    on_equal: &mut impl FnMut(&Expr, &Expr),
    neq_pairs: &mut Vec<(String, String)>,
) {
    match expr {
        Expr::Paren(p) => extract_equality_and_inequality_from_expr(&p.expr, on_equal, neq_pairs),
        Expr::Group(g) => extract_equality_and_inequality_from_expr(&g.expr, on_equal, neq_pairs),
        Expr::Binary(b) => match b.op {
            BinOp::Or(_) => {
                // Disjunction invalidates strict conjunctive binding
            }
            BinOp::And(_) => {
                extract_equality_and_inequality_from_expr(&b.left, on_equal, neq_pairs);
                extract_equality_and_inequality_from_expr(&b.right, on_equal, neq_pairs);
            }
            BinOp::Eq(_) => on_equal(&b.left, &b.right),
            BinOp::Ne(_) => {
                if let (Some(r1), Some(r2)) = (
                    extract_path_root_from_expr(&b.left),
                    extract_path_root_from_expr(&b.right),
                ) {
                    if r1 != r2 {
                        neq_pairs.push((r1, r2));
                    }
                }
            }
            _ => {}
        },
        Expr::MethodCall(mc) => {
            if mc.method == "eq" && mc.args.len() == 1 {
                on_equal(&mc.receiver, &mc.args[0]);
            } else if mc.method == "ne" && mc.args.len() == 1 {
                if let (Some(r1), Some(r2)) = (
                    extract_path_root_from_expr(&mc.receiver),
                    extract_path_root_from_expr(&mc.args[0]),
                ) {
                    if r1 != r2 {
                        neq_pairs.push((r1, r2));
                    }
                }
            }
        }
        _ => {}
    }
}

fn is_non_key_meta_member(name: &str) -> bool {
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

fn expr_accesses_non_key_meta(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_accesses_non_key_meta(&p.expr),
        Expr::Group(g) => expr_accesses_non_key_meta(&g.expr),
        Expr::Reference(r) => expr_accesses_non_key_meta(&r.expr),
        Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => expr_accesses_non_key_meta(&u.expr),
        Expr::Field(f) => {
            if let syn::Member::Named(ref id) = f.member {
                if is_non_key_meta_member(&id.to_string()) {
                    return true;
                }
            }
            expr_accesses_non_key_meta(&f.base)
        }
        Expr::MethodCall(mc) => {
            if is_non_key_meta_member(&mc.method.to_string()) {
                return true;
            }
            expr_accesses_non_key_meta(&mc.receiver)
        }
        Expr::Call(c) => {
            if let Expr::Path(ref p) = *c.func {
                if p.path.segments.last().map(|s| s.ident == "Some").unwrap_or(false)
                    && c.args.len() == 1
                {
                    return expr_accesses_non_key_meta(&c.args[0]);
                }
            }
            false
        }
        _ => false,
    }
}

fn account_key_root(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Paren(p) => account_key_root(&p.expr),
        Expr::Group(g) => account_key_root(&g.expr),
        Expr::Reference(r) => account_key_root(&r.expr),
        Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => account_key_root(&u.expr),
        Expr::Call(c) => {
            if let Expr::Path(ref p) = *c.func {
                if p.path.segments.last().map(|s| s.ident == "Some").unwrap_or(false)
                    && c.args.len() == 1
                {
                    return account_key_root(&c.args[0]);
                }
            }
            None
        }
        Expr::MethodCall(m) if m.method == "key" && m.args.is_empty() => {
            extract_path_root_from_expr(&m.receiver)
        }
        Expr::Field(f) if matches!(&f.member, syn::Member::Named(id) if id == "key") => {
            extract_path_root_from_expr(&f.base)
        }
        _ => None,
    }
}

fn pair_key_bindings(lhs: &Expr, rhs: &Expr) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let (Some(a), Some(b)) = (
        extract_path_root_from_expr(lhs),
        extract_path_root_from_expr(rhs),
    ) {
        if a != b {
            if account_key_root(rhs).is_some() && !expr_accesses_non_key_meta(lhs) {
                out.push((a.clone(), b.clone()));
            }
            if account_key_root(lhs).is_some() && !expr_accesses_non_key_meta(rhs) {
                out.push((b, a));
            }
        }
    }
    out
}

fn build_constraint_node(expr: &Expr) -> ConstraintNode {
    match expr {
        Expr::Paren(p) => build_constraint_node(&p.expr),
        Expr::Group(g) => build_constraint_node(&g.expr),
        Expr::Binary(b) => match b.op {
            BinOp::And(_) => ConstraintNode::And(vec![
                build_constraint_node(&b.left),
                build_constraint_node(&b.right),
            ]),
            BinOp::Or(_) => ConstraintNode::Or(vec![
                build_constraint_node(&b.left),
                build_constraint_node(&b.right),
            ]),
            BinOp::Eq(_) => {
                let pairs = pair_key_bindings(&b.left, &b.right);
                if pairs.is_empty() {
                    ConstraintNode::Empty
                } else {
                    ConstraintNode::KeyPairs(pairs)
                }
            }
            _ => ConstraintNode::Empty,
        },
        Expr::MethodCall(mc) if mc.method == "eq" && mc.args.len() == 1 => {
            let pairs = pair_key_bindings(&mc.receiver, &mc.args[0]);
            if pairs.is_empty() {
                ConstraintNode::Empty
            } else {
                ConstraintNode::KeyPairs(pairs)
            }
        }
        _ => ConstraintNode::Empty,
    }
}

fn parse_account_attr(tokens: TokenStream) -> ParsedAccountAttr {
    let raw = compact_tokens(&tokens);
    let mut flags = Vec::new();
    let mut kv = BTreeMap::new();
    let mut kv_expr_idents = BTreeMap::new();
    let mut has_ones = Vec::new();
    let mut address_refs = Vec::new();
    let mut constraint_nodes = Vec::new();
    let mut equality_pairs = Vec::new();
    let mut key_bindings = Vec::new();
    let mut inequality_pairs = Vec::new();

    for part in split_top_level_commas(tokens) {
        if let Some(eq_idx) = find_top_level_single_eq(&part) {
            let key_ts: TokenStream = part[..eq_idx].iter().cloned().collect();
            let key = compact_tokens(&key_ts).to_lowercase();
            let val_tokens = strip_at_error(&part[eq_idx + 1..]);
            let val_ts: TokenStream = val_tokens.into_iter().collect();
            let val_str = compact_tokens(&val_ts);

            if key == "has_one" {
                has_ones.push(val_str.clone());
            }

            if let Ok(expr) = syn::parse2::<Expr>(val_ts.clone()) {
                let (mut idents, _) = collect_expr_idents(&expr);
                if key == "address" {
                    if let Some(root) = extract_path_root_from_expr(&expr) {
                        idents.insert(0, root.clone());
                        if let Some(kroot) = account_key_root(&expr) {
                            address_refs.push(ParsedAddressRef {
                                root: kroot,
                                is_key_expr: true,
                            });
                        } else if !expr_accesses_non_key_meta(&expr) {
                            address_refs.push(ParsedAddressRef {
                                root,
                                is_key_expr: false,
                            });
                        }
                    }
                }
                kv_expr_idents.insert(key.clone(), idents);
                if key == "constraint" {
                    constraint_nodes.push(build_constraint_node(&expr));
                    extract_equality_and_inequality_from_expr(
                        &expr,
                        &mut |lhs, rhs| {
                            if let (Some(a), Some(b)) = (
                                extract_path_root_from_expr(lhs),
                                extract_path_root_from_expr(rhs),
                            ) {
                                if a != b {
                                    if account_key_root(rhs).is_some()
                                        && !expr_accesses_non_key_meta(lhs)
                                    {
                                        key_bindings.push((a.clone(), b.clone()));
                                    }
                                    if account_key_root(lhs).is_some()
                                        && !expr_accesses_non_key_meta(rhs)
                                    {
                                        key_bindings.push((b.clone(), a.clone()));
                                    }
                                    equality_pairs.push((a, b));
                                }
                            }
                        },
                        &mut inequality_pairs,
                    );
                }
            } else {
                let idents = collect_token_idents_no_literals(&val_ts);
                kv_expr_idents.insert(key.clone(), idents);
            }
            kv.insert(key, val_str);
        } else {
            let flag_tokens = strip_at_error(&part);
            let flag_ts: TokenStream = flag_tokens.into_iter().collect();
            let flag_str = compact_tokens(&flag_ts).to_lowercase();
            if !flag_str.is_empty() {
                flags.push(flag_str);
            }
        }
    }

    ParsedAccountAttr {
        flags,
        kv,
        kv_expr_idents,
        has_ones,
        address_refs,
        constraint_nodes,
        equality_pairs,
        key_bindings,
        inequality_pairs,
        raw,
    }
}

fn extract_account_inner_type(ty: &Type) -> Option<String> {
    fn unwrap_box_option(ty: &Type) -> &Type {
        if let Type::Path(tp) = ty {
            if let Some(seg) = tp.path.segments.last() {
                let id = seg.ident.to_string();
                if id == "Box" || id == "Option" {
                    if let PathArguments::AngleBracketed(ref ab) = seg.arguments {
                        for arg in &ab.args {
                            if let GenericArgument::Type(inner) = arg {
                                return unwrap_box_option(inner);
                            }
                        }
                    }
                }
            }
        }
        ty
    }
    let core = unwrap_box_option(ty);
    if let Type::Path(tp) = core {
        if let Some(seg) = tp.path.segments.last() {
            if seg.ident == "Account" || seg.ident == "AccountLoader" {
                if let PathArguments::AngleBracketed(ref ab) = seg.arguments {
                    for arg in &ab.args {
                        if let GenericArgument::Type(inner) = arg {
                            return Some(compact_tokens(&inner.to_token_stream()));
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_context_struct_from_type(ty: &Type) -> Option<String> {
    if let Type::Path(tp) = ty {
        if let Some(seg) = tp.path.segments.last() {
            if seg.ident == "Context" {
                if let PathArguments::AngleBracketed(ref ab) = seg.arguments {
                    for arg in ab.args.iter().rev() {
                        if let GenericArgument::Type(Type::Path(inner_tp)) = arg {
                            if let Some(inner_seg) = inner_tp.path.segments.last() {
                                return Some(inner_seg.ident.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

/// Extract `(acct_name, optional_subfield)` from `ctx.accounts.<acct>` or `ctx.accounts.<acct>.<sub...>`
pub fn extract_ctx_account_access(expr: &Expr) -> Option<(String, Option<String>)> {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = expr;
    loop {
        match cur {
            Expr::Field(ef) => {
                if let syn::Member::Named(ref id) = ef.member {
                    parts.push(id.to_string());
                } else {
                    return None;
                }
                cur = &ef.base;
            }
            Expr::MethodCall(mc) => {
                cur = &mc.receiver;
            }
            Expr::Reference(r) => cur = &r.expr,
            Expr::Paren(p) => cur = &p.expr,
            Expr::Try(t) => cur = &t.expr,
            Expr::Unary(u) => cur = &u.expr,
            Expr::Path(p) => {
                if let Some(seg) = p.path.segments.last() {
                    parts.push(seg.ident.to_string());
                }
                break;
            }
            _ => return None,
        }
    }
    parts.reverse();
    // Look for ["ctx", "accounts", acct, ...] or ["accounts", acct, ...]
    for i in 0..parts.len() {
        if parts[i] == "accounts" && i + 1 < parts.len() {
            let acct = parts[i + 1].clone();
            let sub = parts.get(i + 2).cloned();
            return Some((acct, sub));
        }
    }
    None
}

fn pat_ident_name(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Type(pt) => pat_ident_name(&pt.pat),
        Pat::Reference(pr) => pat_ident_name(&pr.pat),
        _ => None,
    }
}

fn is_lamports_borrow_mut_zero(assign: &ExprAssign) -> bool {
    let lhs_str = compact_tokens(&assign.left.to_token_stream());
    let rhs_str = compact_tokens(&assign.right.to_token_stream());
    let rhs_is_zero = rhs_str == "0" || rhs_str == "0u64" || rhs_str == "0_u64";
    rhs_is_zero && lhs_str.contains("lamports.borrow_mut()")
}

fn contains_checked_or_saturating(expr: &Expr) -> bool {
    let s = compact_tokens(&expr.to_token_stream());
    s.contains("checked_add")
        || s.contains("checked_sub")
        || s.contains("checked_mul")
        || s.contains("checked_div")
        || s.contains("saturating_")
}

struct FnBodyVisitor {
    has_find_program_address: bool,
    has_cpi_context_new: bool,
    has_closed_discriminator: bool,
    has_closed_discriminator_check: bool,
    has_modern_assign: bool,
    has_modern_realloc_zero: bool,
    has_is_initialized_guard: bool,
    has_t2022_mention: bool,
    validation_lines: Vec<usize>,
    sysvar_checked_names: HashSet<String>,
    inequality_pairs: Vec<(String, String)>,
    mut_borrowed_ctx_fields: HashSet<String>,
    let_bindings: HashMap<String, Vec<LetBindingInfo>>,
    mutated_program_id_vars: HashMap<String, Vec<usize>>,
    seed_var_defs: HashMap<String, SeedDefInfo>,
    arith_events: Vec<ArithEvent>,
    invoke_events: Vec<InvokeEvent>,
    cpi_signer_events: Vec<CpiSignerEvent>,
    t2022_ext_events: Vec<T2022ExtEvent>,
    t2022_cpi_events: Vec<T2022CpiEvent>,
    pda_create_events: Vec<PdaCreateEvent>,
    manual_close_events: Vec<ManualCloseEvent>,
    manual_init_events: Vec<ManualInitEvent>,
    cpi_call_names: Vec<String>,
    try_from_slice_accts: Vec<(String, usize, usize, usize)>,
    serialized_accts: HashSet<String>,
    in_checked_call: bool,
}

impl FnBodyVisitor {
    fn new() -> Self {
        Self {
            has_find_program_address: false,
            has_cpi_context_new: false,
            has_closed_discriminator: false,
            has_closed_discriminator_check: false,
            has_modern_assign: false,
            has_modern_realloc_zero: false,
            has_is_initialized_guard: false,
            has_t2022_mention: false,
            validation_lines: Vec::new(),
            sysvar_checked_names: HashSet::new(),
            inequality_pairs: Vec::new(),
            mut_borrowed_ctx_fields: HashSet::new(),
            let_bindings: HashMap::new(),
            mutated_program_id_vars: HashMap::new(),
            seed_var_defs: HashMap::new(),
            arith_events: Vec::new(),
            invoke_events: Vec::new(),
            cpi_signer_events: Vec::new(),
            t2022_ext_events: Vec::new(),
            t2022_cpi_events: Vec::new(),
            pda_create_events: Vec::new(),
            manual_close_events: Vec::new(),
            manual_init_events: Vec::new(),
            cpi_call_names: Vec::new(),
            try_from_slice_accts: Vec::new(),
            serialized_accts: HashSet::new(),
            in_checked_call: false,
        }
    }

    fn record_t2022_ext_if_match(&mut self, full_path: &str, span: proc_macro2::Span) {
        // `ErrorCode::NoExtraAccountsForTransferHook` is an error variant, not an
        // extension authority write. Keep AuthorityType:: and extension:: paths.
        let is_error_variant = (full_path.contains("ErrorCode::")
            || full_path.contains("Error::")
            || full_path.contains("::errors::"))
            && !full_path.contains("AuthorityType::")
            && !full_path.contains("extension::");
        if is_error_variant {
            return;
        }
        if full_path.contains("token_2022")
            || full_path.contains("Token2022")
            || full_path.contains("token_interface")
            || full_path.contains("transfer_hook")
            || full_path.contains("TransferHook")
            || full_path.contains("permanent_delegate")
            || full_path.contains("PermanentDelegate")
        {
            self.has_t2022_mention = true;
        }
        let lower = full_path.to_lowercase();
        let ext = if lower.contains("permanentdelegate") || lower.contains("permanent_delegate") {
            Some("PermanentDelegate")
        } else if lower.contains("transferhook") || lower.contains("transfer_hook") {
            Some("TransferHook")
        } else {
            None
        };
        if let Some(ext_kind) = ext {
            let st = span.start();
            let en = span.end();
            // Avoid duplicating identical line+ext
            if !self
                .t2022_ext_events
                .iter()
                .any(|e| e.line == st.line && e.ext_kind == ext_kind)
            {
                self.t2022_ext_events.push(T2022ExtEvent {
                    ext_kind: ext_kind.to_string(),
                    line: st.line,
                    col: st.column + 1,
                    end_line: en.line,
                });
            }
        }
    }

    fn inspect_macro(&mut self, mac: &syn::Macro, line: usize) {
        let mac_name = mac
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if mac_name.starts_with("require") || mac_name.starts_with("assert") {
            self.validation_lines.push(line);
            let body_s = compact_tokens(&mac.tokens);
            if body_s.contains("is_initialized") || body_s.contains("discriminator") {
                self.has_is_initialized_guard = true;
            }
            if body_s.contains("check_id") || body_s.contains("sysvar::") {
                check_sysvar_name_in_str(&body_s, &mut self.sysvar_checked_names);
            }
            if mac_name == "require_keys_neq" || mac_name == "require_neq" || mac_name == "assert_ne"
            {
                let parts = split_top_level_commas(mac.tokens.clone());
                if parts.len() >= 2 {
                    let ts1: TokenStream = parts[0].iter().cloned().collect();
                    let ts2: TokenStream = parts[1].iter().cloned().collect();
                    if let (Ok(e1), Ok(e2)) = (syn::parse2::<Expr>(ts1), syn::parse2::<Expr>(ts2)) {
                        if let (Some(r1), Some(r2)) = (
                            extract_path_root_from_expr(&e1),
                            extract_path_root_from_expr(&e2),
                        ) {
                            if r1 != r2 {
                                self.inequality_pairs.push((r1, r2));
                            }
                        }
                    }
                }
            } else {
                let parts = split_top_level_commas(mac.tokens.clone());
                if let Some(p0) = parts.first() {
                    let ts0: TokenStream = p0.iter().cloned().collect();
                    if let Ok(e0) = syn::parse2::<Expr>(ts0) {
                        extract_equality_and_inequality_from_expr(
                            &e0,
                            &mut |_, _| {},
                            &mut self.inequality_pairs,
                        );
                    }
                }
            }
        }
    }
}

fn check_sysvar_name_in_str(s: &str, out: &mut HashSet<String>) {
    let lower = s.to_lowercase();
    for sv in [
        "rent",
        "clock",
        "slot_hashes",
        "instructions",
        "stake_history",
        "epoch_schedule",
    ] {
        if lower.contains(sv) {
            out.insert(sv.to_string());
        }
    }
}

impl<'ast> Visit<'ast> for FnBodyVisitor {
    fn visit_local(&mut self, node: &'ast Local) {
        if let (Some(var_name), Some(init)) = (pat_ident_name(&node.pat), &node.init) {
            let rhs_str = compact_tokens(&init.expr.to_token_stream());
            let line = node.span().start().line;
            let is_sys = rhs_str.contains("system_instruction::");
            let mut spl_first_ctx = None;
            if rhs_str.contains("spl_token::instruction::")
                || rhs_str.contains("spl_token_2022::instruction::")
            {
                // Extract first arg from call inside init.expr
                fn find_spl_call(e: &Expr) -> Option<String> {
                    match e {
                        Expr::Try(t) => find_spl_call(&t.expr),
                        Expr::Call(c) => {
                            let f = compact_tokens(&c.func.to_token_stream());
                            if f.contains("spl_token::instruction::")
                                || f.contains("spl_token_2022::instruction::")
                            {
                                if let Some(first) = c.args.first() {
                                    if let Some((acct, _)) = extract_ctx_account_access(first) {
                                        return Some(acct);
                                    }
                                }
                            }
                            None
                        }
                        Expr::MethodCall(mc) => find_spl_call(&mc.receiver),
                        _ => None,
                    }
                }
                spl_first_ctx = find_spl_call(&init.expr);
            }
            self.let_bindings
                .entry(var_name.clone())
                .or_default()
                .push(LetBindingInfo {
                    line,
                    rhs_str: rhs_str.clone(),
                    is_system_instruction: is_sys,
                    spl_token_first_arg_ctx_field: spl_first_ctx,
                });

            // Record seed-like variable definitions (e.g. `let seeds = &[...]`, `let signer_seeds = ...`)
            let v_low = var_name.to_lowercase();
            if v_low.contains("seed") || v_low.contains("signer") || rhs_str.contains(".bump") {
                let (idents, ctx_accts) = collect_expr_idents(&init.expr);
                self.seed_var_defs.insert(
                    var_name.clone(),
                    SeedDefInfo {
                        raw_str: rhs_str.clone(),
                        idents,
                        ctx_account_fields: ctx_accts,
                    },
                );
            }

            // Track `let mut storage = ctx.accounts.user.try_borrow_mut_data()?;` -> alias map
            if rhs_str.contains("try_borrow_mut_data") || rhs_str.contains("borrow_mut") {
                if let Some((acct, _)) = extract_ctx_account_access(&init.expr) {
                    self.let_bindings
                        .entry(format!("__data_alias__{}", var_name))
                        .or_default()
                        .push(LetBindingInfo {
                            line,
                            rhs_str: acct,
                            is_system_instruction: false,
                            spl_token_first_arg_ctx_field: None,
                        });
                }
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_reference(&mut self, node: &'ast ExprReference) {
        if node.mutability.is_some() {
            if let Some((acct, _)) = extract_ctx_account_access(&node.expr) {
                self.mut_borrowed_ctx_fields.insert(acct);
            }
        }
        visit::visit_expr_reference(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast ExprAssign) {
        if is_lamports_borrow_mut_zero(node) {
            let st = node.span().start();
            let en = node.span().end();
            self.manual_close_events.push(ManualCloseEvent {
                line: st.line,
                col: st.column + 1,
                end_line: en.line,
            });
        }
        // Track `ix.program_id = ...` mutation
        if let Expr::Field(ref ef) = *node.left {
            if let syn::Member::Named(ref id) = ef.member {
                if id == "program_id" {
                    if let Some(root) = extract_path_root_from_expr(&ef.base) {
                        self.mutated_program_id_vars
                            .entry(root)
                            .or_default()
                            .push(node.span().start().line);
                    }
                }
            }
        }
        // Track direct field writes on ctx.accounts.<acct>
        if let Some((acct, _)) = extract_ctx_account_access(&node.left) {
            self.mut_borrowed_ctx_fields.insert(acct);
        }
        // Check arithmetic on RHS of assignment (e.g. `vault.balance = vault.balance - amount`)
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        let is_arith_assign = matches!(
            node.op,
            BinOp::AddAssign(_)
                | BinOp::SubAssign(_)
                | BinOp::MulAssign(_)
                | BinOp::DivAssign(_)
        );
        let is_arith_bin = matches!(
            node.op,
            BinOp::Add(_) | BinOp::Sub(_) | BinOp::Mul(_) | BinOp::Div(_)
        );
        if (is_arith_assign || is_arith_bin) && !self.in_checked_call {
            if !contains_checked_or_saturating(&node.right) {
                let (lhs_idents, _) = collect_expr_idents(&node.left);
                let (rhs_idents, _) = collect_expr_idents(&node.right);
                let st = node.span().start();
                let en = node.span().end();
                self.arith_events.push(ArithEvent {
                    line: st.line,
                    col: st.column + 1,
                    end_line: en.line,
                    op: compact_tokens(&node.op.to_token_stream()),
                    is_assign: is_arith_assign,
                    lhs_idents,
                    rhs_idents,
                    expr_str: compact_tokens(&node.to_token_stream()),
                });
            }
        }
        if matches!(node.op, BinOp::Ne(_)) {
            if let (Some(r1), Some(r2)) = (
                extract_path_root_from_expr(&node.left),
                extract_path_root_from_expr(&node.right),
            ) {
                if r1 != r2 {
                    self.inequality_pairs.push((r1, r2));
                }
            }
            let s = compact_tokens(&node.to_token_stream());
            if s.contains("CLOSED_ACCOUNT_DISCRIMINATOR") {
                self.has_closed_discriminator_check = true;
            }
            if s.contains("is_initialized") {
                self.has_is_initialized_guard = true;
            }
        }
        if matches!(node.op, BinOp::Eq(_)) {
            let s = compact_tokens(&node.to_token_stream());
            if s.contains("CLOSED_ACCOUNT_DISCRIMINATOR") {
                self.has_closed_discriminator_check = true;
            }
            if s.contains("is_initialized") {
                self.has_is_initialized_guard = true;
            }
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        let full = compact_tokens(&node.path.to_token_stream());
        if full.contains("CLOSED_ACCOUNT_DISCRIMINATOR") {
            self.has_closed_discriminator = true;
        }
        if full.contains("is_initialized") {
            self.has_is_initialized_guard = true;
        }
        self.record_t2022_ext_if_match(&full, node.span());
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_struct(&mut self, node: &'ast ExprStruct) {
        let full = compact_tokens(&node.path.to_token_stream());
        self.record_t2022_ext_if_match(&full, node.span());
        visit::visit_expr_struct(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast ExprField) {
        if let syn::Member::Named(ref id) = node.member {
            if id == "is_initialized" || id == "discriminator" {
                self.has_is_initialized_guard = true;
            }
        }
        visit::visit_expr_field(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        let cond_str = compact_tokens(&node.cond.to_token_stream());
        let then_str = compact_tokens(&node.then_branch.to_token_stream());
        if cond_str.contains("sysvar::") || cond_str.contains("check_id") {
            check_sysvar_name_in_str(&cond_str, &mut self.sysvar_checked_names);
        }
        if cond_str.contains("is_initialized") || cond_str.contains("discriminator") {
            self.has_is_initialized_guard = true;
        }
        if then_str.contains("Err(") || then_str.contains("err!(") || then_str.contains("return") {
            // `if a.key() == b.key() { return Err(...); }` guards against duplicate accounts
            extract_equality_and_inequality_from_expr(
                &node.cond,
                &mut |lhs, rhs| {
                    if let (Some(a), Some(b)) = (
                        extract_path_root_from_expr(lhs),
                        extract_path_root_from_expr(rhs),
                    ) {
                        if a != b {
                            self.inequality_pairs.push((a, b));
                        }
                    }
                },
                &mut Vec::new(),
            );
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        self.inspect_macro(&node.mac, node.span().start().line);
        visit::visit_stmt_macro(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        self.inspect_macro(&node.mac, node.span().start().line);
        visit::visit_expr_macro(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        let func_str = compact_tokens(&node.func.to_token_stream());
        let last_seg = match &*node.func {
            Expr::Path(p) => p
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default(),
            _ => String::new(),
        };
        let st = node.span().start();
        let en = node.span().end();

        if func_str.contains("find_program_address") {
            self.has_find_program_address = true;
        }
        if func_str.contains("create_program_address") {
            self.pda_create_events.push(PdaCreateEvent {
                line: st.line,
                col: st.column + 1,
                end_line: en.line,
            });
        }
        if func_str.contains("CpiContext::new") && !func_str.contains("new_with_signer") {
            self.has_cpi_context_new = true;
        }
        if func_str.contains("check_id") && func_str.contains("sysvar") {
            check_sysvar_name_in_str(&func_str, &mut self.sysvar_checked_names);
        }
        if matches!(last_seg.as_str(), "validate" | "whitelist" | "verify")
            || last_seg.starts_with("validate_")
            || last_seg.starts_with("verify_")
        {
            self.validation_lines.push(st.line);
        }

        // Token-2022 extension calls
        self.record_t2022_ext_if_match(&func_str, node.span());

        // Token-2022 CPI calls
        if matches!(
            last_seg.as_str(),
            "mint_to_checked"
                | "mint_to"
                | "transfer_checked_with_fee"
                | "transfer_checked"
                | "initialize_mint"
                | "set_transfer_hook"
        ) {
            let is_explicit = func_str.contains("token_2022")
                || func_str.contains("Token2022")
                || func_str.contains("token_interface")
                || func_str.contains("transfer_hook");
            if is_explicit {
                self.has_t2022_mention = true;
            }
            // Ignore instruction builders `spl_token_2022::instruction::mint_to_checked` (those are checked by invoke/invoke_signed)
            if !func_str.contains("::instruction::") {
                self.t2022_cpi_events.push(T2022CpiEvent {
                    fn_name: last_seg.clone(),
                    line: st.line,
                    col: st.column + 1,
                    end_line: en.line,
                    is_explicit_t2022: is_explicit,
                });
                self.cpi_call_names.push(last_seg.clone());
            }
        }

        // Raw invoke / invoke_signed
        if last_seg == "invoke" || last_seg == "invoke_signed" {
            self.cpi_call_names.push(last_seg.clone());
            let ix_var = node.args.first().and_then(extract_path_root_from_expr);
            let mut arg_idents = Vec::new();
            let mut arg_ctx_fields = Vec::new();
            for a in &node.args {
                let (ids, ctxs) = collect_expr_idents(a);
                arg_idents.extend(ids);
                for (acct, _) in ctxs {
                    arg_ctx_fields.push(acct);
                }
            }
            let raw_args = compact_tokens(&node.args.to_token_stream());
            self.invoke_events.push(InvokeEvent {
                kind: last_seg.clone(),
                line: st.line,
                col: st.column + 1,
                end_line: en.line,
                ix_var,
                raw_args: raw_args.clone(),
                arg_idents: arg_idents.clone(),
                arg_ctx_fields: arg_ctx_fields.clone(),
            });

            if last_seg == "invoke_signed" {
                let first_str = node
                    .args
                    .first()
                    .map(|a| compact_tokens(&a.to_token_stream()))
                    .unwrap_or_default();
                let first_ctx_only: Vec<String> = node
                    .args
                    .first()
                    .map(|a| collect_expr_idents(a).1.into_iter().map(|(x, _)| x).collect())
                    .unwrap_or_default();
                let seeds_arg = node.args.iter().nth(2);
                let (s_ids, s_ctxs) = seeds_arg
                    .map(collect_expr_idents)
                    .unwrap_or_else(|| (Vec::new(), Vec::new()));
                let seeds_str = seeds_arg
                    .map(|a| compact_tokens(&a.to_token_stream()))
                    .unwrap_or_default();
                self.cpi_signer_events.push(CpiSignerEvent {
                    kind: "invoke_signed".into(),
                    line: st.line,
                    col: st.column + 1,
                    end_line: en.line,
                    first_arg_str: first_str,
                    first_arg_ctx_fields: first_ctx_only,
                    first_arg_first_ident: node.args.first().and_then(extract_path_root_from_expr),
                    seeds_arg_str: seeds_str,
                    seeds_idents: s_ids,
                    seeds_ctx_account_fields: s_ctxs,
                    full_call_str: compact_tokens(&node.to_token_stream()),
                });
            }
        }

        // CpiContext::new_with_signer
        if func_str.contains("CpiContext::new_with_signer") {
            self.cpi_call_names
                .push("CpiContext::new_with_signer".into());
            let first_arg = node.args.first();
            let first_str = first_arg
                .map(|a| compact_tokens(&a.to_token_stream()))
                .unwrap_or_default();
            let first_ctx_fields: Vec<String> = first_arg
                .map(|a| collect_expr_idents(a).1.into_iter().map(|(x, _)| x).collect())
                .unwrap_or_default();
            let first_ident = first_arg.and_then(extract_path_root_from_expr);
            let seeds_arg = node.args.iter().nth(2);
            let (s_ids, s_ctxs) = seeds_arg
                .map(collect_expr_idents)
                .unwrap_or_else(|| (Vec::new(), Vec::new()));
            let seeds_str = seeds_arg
                .map(|a| compact_tokens(&a.to_token_stream()))
                .unwrap_or_default();
            self.cpi_signer_events.push(CpiSignerEvent {
                kind: "CpiContext::new_with_signer".into(),
                line: st.line,
                col: st.column + 1,
                end_line: en.line,
                first_arg_str: first_str,
                first_arg_ctx_fields: first_ctx_fields,
                first_arg_first_ident: first_ident,
                seeds_arg_str: seeds_str,
                seeds_idents: s_ids,
                seeds_ctx_account_fields: s_ctxs,
                full_call_str: compact_tokens(&node.to_token_stream()),
            });
        }

        // Manual Borsh deserialization `try_from_slice(&ctx.accounts.<acct>.data.borrow())`
        if last_seg == "try_from_slice" {
            if let Some(a0) = node.args.first() {
                let (_, ctxs) = collect_expr_idents(a0);
                for (acct, _) in ctxs {
                    self.try_from_slice_accts
                        .push((acct, st.line, st.column + 1, en.line));
                }
            }
        }

        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let m = node.method.to_string();
        let st = node.span().start();
        let en = node.span().end();

        if m == "assign" {
            let args_s = compact_tokens(&node.args.to_token_stream());
            if args_s.contains("system_program") || args_s.contains("System::id") {
                self.has_modern_assign = true;
            }
        }
        if m == "realloc" {
            if let Some(a0) = node.args.first() {
                let a0_s = compact_tokens(&a0.to_token_stream());
                if a0_s == "0" || a0_s == "0usize" {
                    self.has_modern_realloc_zero = true;
                }
            }
        }
        if m == "with_signer" {
            self.cpi_call_names.push("with_signer".into());
            let seeds_arg = node.args.first();
            let (s_ids, s_ctxs) = seeds_arg
                .map(collect_expr_idents)
                .unwrap_or_else(|| (Vec::new(), Vec::new()));
            let seeds_str = seeds_arg
                .map(|a| compact_tokens(&a.to_token_stream()))
                .unwrap_or_default();
            let recv_str = compact_tokens(&node.receiver.to_token_stream());
            let (_, recv_ctxs) = collect_expr_idents(&node.receiver);
            self.cpi_signer_events.push(CpiSignerEvent {
                kind: "with_signer".into(),
                line: st.line,
                col: st.column + 1,
                end_line: en.line,
                first_arg_str: recv_str,
                first_arg_ctx_fields: recv_ctxs.into_iter().map(|(a, _)| a).collect(),
                first_arg_first_ident: None,
                seeds_arg_str: seeds_str,
                seeds_idents: s_ids,
                seeds_ctx_account_fields: s_ctxs,
                full_call_str: compact_tokens(&node.to_token_stream()),
            });
        }
        if m == "serialize" {
            if let Some(a0) = node.args.first() {
                let (_, ctxs) = collect_expr_idents(a0);
                for (acct, _) in ctxs {
                    self.serialized_accts.insert(acct);
                }
                if let Some(root) = extract_path_root_from_expr(a0) {
                    if let Some(aliases) = self.let_bindings.get(&format!("__data_alias__{}", root))
                    {
                        for al in aliases {
                            self.serialized_accts.insert(al.rhs_str.clone());
                        }
                    }
                }
            }
        }
        if m == "validate" || m == "verify" {
            self.validation_lines.push(st.line);
        }

        let prev_checked = self.in_checked_call;
        if m.starts_with("checked_") || m.starts_with("saturating_") {
            self.in_checked_call = true;
        }
        visit::visit_expr_method_call(self, node);
        self.in_checked_call = prev_checked;
    }
}

struct FileAstVisitor<'a> {
    filename: &'a str,
    lines: &'a [String],
    in_program_mod: bool,
    accounts_structs: Vec<ParsedAccountsStruct>,
    state_structs: Vec<ParsedStateStruct>,
    functions: Vec<ParsedFunction>,
}

impl<'a> FileAstVisitor<'a> {
    fn raw_line(&self, line: usize) -> String {
        if line >= 1 && line <= self.lines.len() {
            self.lines[line - 1].trim().to_string()
        } else {
            String::new()
        }
    }

    fn parse_struct_field(&self, f: &Field) -> Option<ParsedField> {
        let ident = f.ident.as_ref()?;
        let name = ident.to_string();
        let ty = compact_tokens(&f.ty.to_token_stream());
        let account_inner_ty = extract_account_inner_type(&f.ty);
        let st = ident.span().start();
        let en = f.ty.span().end();
        let attr_start_line = f
            .attrs
            .iter()
            .map(|a| a.span().start().line)
            .min()
            .unwrap_or(st.line);
        let has_check_comment = field_has_check_doc(&f.attrs);
        let mut parsed_attrs = Vec::new();
        for a in &f.attrs {
            if a.path().is_ident("account") {
                match &a.meta {
                    syn::Meta::List(list) => {
                        parsed_attrs.push(parse_account_attr(list.tokens.clone()));
                    }
                    syn::Meta::Path(_) => {
                        parsed_attrs.push(ParsedAccountAttr {
                            flags: Vec::new(),
                            kv: BTreeMap::new(),
                            kv_expr_idents: BTreeMap::new(),
                            has_ones: Vec::new(),
                            address_refs: Vec::new(),
                            constraint_nodes: Vec::new(),
                            equality_pairs: Vec::new(),
                            key_bindings: Vec::new(),
                            inequality_pairs: Vec::new(),
                            raw: String::new(),
                        });
                    }
                    _ => {}
                }
            }
        }
        Some(ParsedField {
            name,
            ty,
            account_inner_ty,
            line: st.line,
            col: st.column + 1,
            end_line: en.line,
            attr_start_line,
            raw: self.raw_line(st.line),
            has_check_comment,
            attrs: parsed_attrs,
        })
    }

    fn parse_fn_common(
        &mut self,
        sig: &syn::Signature,
        block: &syn::Block,
        span_start: usize,
        span_end: usize,
    ) {
        let name = sig.ident.to_string();
        let mut params = Vec::new();
        let mut context_struct = None;
        for arg in &sig.inputs {
            if let FnArg::Typed(pt) = arg {
                let pname = pat_ident_name(&pt.pat).unwrap_or_default();
                let pty = compact_tokens(&pt.ty.to_token_stream());
                let is_ref = matches!(&*pt.ty, Type::Reference(_));
                if context_struct.is_none() {
                    context_struct = extract_context_struct_from_type(&pt.ty);
                }
                params.push(ParsedParam {
                    name: pname,
                    ty: pty,
                    is_ref,
                });
            }
        }

        let mut bv = FnBodyVisitor::new();
        bv.visit_block(block);

        // Finalize manual_init_events: accounts that were BOTH `try_from_slice`d and `serialize`d
        for (acct, line, col, end_line) in &bv.try_from_slice_accts {
            if bv.serialized_accts.contains(acct) {
                bv.manual_init_events.push(ManualInitEvent {
                    line: *line,
                    col: *col,
                    end_line: *end_line,
                    account_field: acct.clone(),
                });
            }
        }

        let body_text = compact_tokens(&block.to_token_stream());
        self.functions.push(ParsedFunction {
            name,
            file: self.filename.to_string(),
            start_line: span_start,
            end_line: span_end,
            is_program_instruction: self.in_program_mod,
            context_struct,
            params,
            body_text,
            has_find_program_address: bv.has_find_program_address,
            has_cpi_context_new: bv.has_cpi_context_new,
            has_closed_discriminator: bv.has_closed_discriminator,
            has_closed_discriminator_check: bv.has_closed_discriminator_check,
            has_modern_assign: bv.has_modern_assign,
            has_modern_realloc_zero: bv.has_modern_realloc_zero,
            has_is_initialized_guard: bv.has_is_initialized_guard,
            validation_lines: bv.validation_lines,
            sysvar_checked_names: bv.sysvar_checked_names,
            inequality_pairs: bv.inequality_pairs,
            mut_borrowed_ctx_fields: bv.mut_borrowed_ctx_fields,
            let_bindings: bv.let_bindings,
            mutated_program_id_vars: bv.mutated_program_id_vars,
            seed_var_defs: bv.seed_var_defs,
            arith_events: bv.arith_events,
            invoke_events: bv.invoke_events,
            cpi_signer_events: bv.cpi_signer_events,
            t2022_ext_events: bv.t2022_ext_events,
            t2022_cpi_events: bv.t2022_cpi_events,
            pda_create_events: bv.pda_create_events,
            manual_close_events: bv.manual_close_events,
            manual_init_events: bv.manual_init_events,
            cpi_call_names: bv.cpi_call_names,
            has_t2022_mention: bv.has_t2022_mention,
        });
    }
}

impl<'a, 'ast> Visit<'ast> for FileAstVisitor<'a> {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        let prev = self.in_program_mod;
        if has_attr_name(&node.attrs, "program") {
            self.in_program_mod = true;
        }
        visit::visit_item_mod(self, node);
        self.in_program_mod = prev;
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        if has_derive(&node.attrs, "Accounts") {
            let mut fields = Vec::new();
            if let syn::Fields::Named(ref named) = node.fields {
                for f in &named.named {
                    if let Some(pf) = self.parse_struct_field(f) {
                        fields.push(pf);
                    }
                }
            }
            self.accounts_structs.push(ParsedAccountsStruct {
                name: node.ident.to_string(),
                file: self.filename.to_string(),
                line: node.ident.span().start().line,
                fields,
            });
        } else if has_attr_name(&node.attrs, "account")
            || has_derive(&node.attrs, "AnchorDeserialize")
            || has_derive(&node.attrs, "BorshDeserialize")
        {
            let mut fields = Vec::new();
            let mut has_pubkey = false;
            let mut has_auth = false;
            if let syn::Fields::Named(ref named) = node.fields {
                for f in &named.named {
                    if let Some(ref id) = f.ident {
                        let fnm = id.to_string();
                        let fty = compact_tokens(&f.ty.to_token_stream());
                        if fty.contains("Pubkey") {
                            has_pubkey = true;
                        }
                        let low = fnm.to_lowercase();
                        if low.contains("authority")
                            || low.contains("owner")
                            || low.contains("admin")
                            || low.contains("signer")
                            || low.contains("payer")
                        {
                            has_auth = true;
                        }
                        fields.push((fnm, fty));
                    }
                }
            }
            self.state_structs.push(ParsedStateStruct {
                name: node.ident.to_string(),
                file: self.filename.to_string(),
                fields,
                has_pubkey_field: has_pubkey,
                has_authority_like_field: has_auth,
            });
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        let st = node.sig.span().start().line;
        let en = node.block.span().end().line;
        self.parse_fn_common(&node.sig, &node.block, st, en);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if is_cfg_test(&node.attrs) {
            return;
        }
        let st = node.sig.span().start().line;
        let en = node.block.span().end().line;
        self.parse_fn_common(&node.sig, &node.block, st, en);
    }
}

pub fn parse_rust_source(source: &str, filename: &str) -> ParsedFile {
    let lines: Vec<String> = source.lines().map(|l| l.to_string()).collect();
    match syn::parse_file(source) {
        Ok(file_ast) => {
            let mut visitor = FileAstVisitor {
                filename,
                lines: &lines,
                in_program_mod: false,
                accounts_structs: Vec::new(),
                state_structs: Vec::new(),
                functions: Vec::new(),
            };
            visitor.visit_file(&file_ast);
            let accounts_structs = visitor.accounts_structs;
            let state_structs = visitor.state_structs;
            let functions = visitor.functions;
            ParsedFile {
                filename: filename.to_string(),
                lines,
                accounts_structs,
                state_structs,
                functions,
                parse_warning: file_ast.items.is_empty().then(|| {
                    format!("{}: no Rust items found. Check the source and rerun.", filename)
                }),
            }
        }
        Err(err) => ParsedFile {
            filename: filename.to_string(),
            lines,
            accounts_structs: Vec::new(),
            state_structs: Vec::new(),
            functions: Vec::new(),
            parse_warning: Some(format!(
                "{}:{}: syn parse error: {}",
                filename,
                err.span().start().line,
                err
            )),
        },
    }
}

#[allow(dead_code)]
fn _delimiter_check(_: Delimiter) {}
