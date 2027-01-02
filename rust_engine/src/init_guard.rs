use super::pat_ident_name;
use quote::ToTokens;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use syn::{punctuated::Punctuated, Block, Expr, Stmt, Token};

/// The stdlib and syn parsers share the same accepted conditions. "$" is
/// replaced with the flag of the resolved account, never an arbitrary field.
static POLICY: LazyLock<HashMap<String, Vec<String>>> =
    LazyLock::new(|| serde_json::from_str(include_str!("init_guard.json")).expect("init guard policy"));

fn compact(expr: &Expr) -> String {
    if let Expr::Paren(paren) = expr {
        return compact(&paren.expr);
    }
    expr.to_token_stream().to_string().split_whitespace().collect()
}

fn rejection(stmt: &Stmt) -> Option<(String, String)> {
    match stmt {
        Stmt::Expr(Expr::If(branch), _)
            if branch.attrs.is_empty() && branch.else_branch.is_none() =>
        {
            let [Stmt::Expr(Expr::Return(ret), _)] = &branch.then_branch.stmts[..] else {
                return None;
            };
            if !ret.attrs.is_empty() {
                return None;
            }
            match ret.expr.as_deref()? {
                Expr::Call(call) if compact(&call.func) == "Err" => (),
                Expr::Macro(mac) if mac.mac.path.is_ident("err") => (),
                _ => return None,
            }
            Some(("reject_if".into(), compact(&branch.cond)))
        }
        Stmt::Macro(stmt) if stmt.attrs.is_empty() => {
            let kind = stmt.mac.path.get_ident()?.to_string();
            let count = match kind.as_str() {
                "require" => 1,
                "require_eq" | "require_neq" => 2,
                _ => return None,
            };
            let args = stmt.mac.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated).ok()?;
            if args.len() <= count {
                return None;
            }
            Some((kind, args.iter().take(count).map(compact).collect::<Vec<_>>().join(",")))
        }
        _ => None,
    }
}

fn manual_binding(rhs: &str) -> Option<&str> {
    let (ty, data) = rhs.split_once("::try_from_slice(&")?;
    if !ty.chars().all(|ch| ch.is_alphanumeric() || ch == '_' || ch == ':') {
        return None;
    }
    let data = data
        .strip_suffix(".unwrap()")
        .or_else(|| data.strip_suffix('?'))
        .unwrap_or(data);
    let path = data
        .strip_suffix(".data.borrow())")
        .or_else(|| data.strip_suffix(".try_borrow_data()?)"))?;
    let field = path.strip_prefix("ctx.accounts.")?;
    field.chars().all(|ch| ch.is_alphanumeric() || ch == '_').then_some(field)
}

fn init_binding(rhs: &str) -> Option<&str> {
    let path = rhs.strip_prefix("&mut").or_else(|| rhs.strip_prefix('&')).unwrap_or(rhs);
    let field = path.strip_prefix("ctx.accounts.")?;
    field.chars().all(|ch| ch.is_alphanumeric() || ch == '_').then_some(field)
}

/// Only side-effect-free bindings may precede a precondition guard.
fn is_pure_readonly_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) | Expr::Path(_) => true,
        Expr::Paren(p) => is_pure_readonly_expr(&p.expr),
        Expr::Group(g) => is_pure_readonly_expr(&g.expr),
        Expr::Cast(c) => is_pure_readonly_expr(&c.expr),
        Expr::Field(f) => is_pure_readonly_expr(&f.base),
        Expr::Reference(r) => r.mutability.is_none() && is_pure_readonly_expr(&r.expr),
        Expr::Unary(u) => is_pure_readonly_expr(&u.expr),
        Expr::Binary(b) => {
            !matches!(
                b.op,
                syn::BinOp::AddAssign(_)
                    | syn::BinOp::SubAssign(_)
                    | syn::BinOp::MulAssign(_)
                    | syn::BinOp::DivAssign(_)
                    | syn::BinOp::RemAssign(_)
                    | syn::BinOp::BitXorAssign(_)
                    | syn::BinOp::BitAndAssign(_)
                    | syn::BinOp::BitOrAssign(_)
                    | syn::BinOp::ShlAssign(_)
                    | syn::BinOp::ShrAssign(_)
            ) && is_pure_readonly_expr(&b.left)
                && is_pure_readonly_expr(&b.right)
        }
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            matches!(
                m.as_str(),
                "key" | "as_ref" | "to_bytes" | "len" | "is_empty" | "clone" | "copied"
            ) && mc.args.is_empty()
                && is_pure_readonly_expr(&mc.receiver)
        }
        _ => false,
    }
}

fn discriminant_guarded_field<'a>(
    kind: &str,
    condition: &str,
    manual_aliases: &'a HashMap<String, String>,
) -> Option<&'a String> {
    if condition.contains("&&") || condition.contains("||") {
        return None;
    }
    let (lhs, rhs) = match kind {
        "reject_if" => condition.split_once("!=")?,
        "require" => condition.split_once("==")?,
        "require_eq" => condition.split_once(',')?,
        _ => return None,
    };
    if lhs.is_empty()
        || rhs.is_empty()
        || lhs == rhs
        || matches!(lhs, "true" | "false")
        || matches!(rhs, "true" | "false")
    {
        return None;
    }
    for side in [lhs, rhs] {
        if let Some((base, member)) = side.rsplit_once('.') {
            if matches!(member, "discriminant" | "discriminator") {
                if let Some(field) = manual_aliases.get(base) {
                    return Some(field);
                }
            }
        }
    }
    None
}

pub(super) struct GuardAnalysis {
    pub init_if_needed: HashSet<String>,
    pub manual_init: HashSet<String>,
    pub manual_discriminant: HashSet<String>,
}

/// A nested check, side-effecting `let`, or check after a write cannot establish a precondition.
pub(super) fn analyze_guards(block: &Block) -> GuardAnalysis {
    let mut init_if_needed = HashSet::new();
    let mut manual_init = HashSet::new();
    let mut manual_discriminant = HashSet::new();
    let mut init_aliases: HashMap<String, String> = HashMap::new();
    let mut manual_aliases: HashMap<String, String> = HashMap::new();
    for stmt in &block.stmts {
        if let Stmt::Local(local) = stmt {
            let Some(init) = &local.init else { break };
            if !local.attrs.is_empty() {
                break;
            }
            let Some(name) = pat_ident_name(&local.pat) else {
                break;
            };
            if name == "ctx" || name == "_" {
                break;
            }
            let rhs = compact(&init.expr);
            init_aliases.remove(&name);
            manual_aliases.remove(&name);
            if let Some(field) = manual_binding(&rhs) {
                manual_aliases.insert(name, field.to_owned());
            } else if let Some(field) = init_binding(&rhs) {
                init_aliases.insert(name, field.to_owned());
            } else if !is_pure_readonly_expr(&init.expr) {
                break;
            }
            continue;
        }
        let Some((kind, condition)) = rejection(stmt) else { break };
        if let Some(field) = discriminant_guarded_field(&kind, &condition, &manual_aliases) {
            manual_discriminant.insert(field.clone());
        }
        for form in &POLICY[&kind] {
            let (prefix, suffix) = form.split_once('$').unwrap();
            let Some(path) = condition.strip_prefix(prefix).and_then(|p| p.strip_suffix(suffix)) else {
                continue;
            };
            let Some((base, flag)) = path.rsplit_once('.') else { continue };
            if !POLICY["flags"].iter().any(|f| f == flag) { continue; }
            if let Some(field) = manual_aliases.get(base) {
                manual_init.insert(field.clone());
            } else if let Some(field) = init_aliases.get(base) {
                init_if_needed.insert(field.clone());
            } else if let Some(field) = base.strip_prefix("ctx.accounts.") {
                init_if_needed.insert(field.to_owned());
            }
        }
    }
    GuardAnalysis {
        init_if_needed,
        manual_init,
        manual_discriminant,
    }
}
