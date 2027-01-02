mod analyzer;
mod model;
mod output;
mod parser;

use crate::analyzer::{analyze_files, analyze_files_with};
use crate::model::{rule_catalog, ProjectJsonInput, Severity};
use crate::output::{render_diff, render_sarif, render_text};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process;
use walkdir::WalkDir;

const SKIP_DIRS: &[&str] = &[
    "target",
    ".git",
    "node_modules",
    ".anchor",
    ".venv",
    "__pycache__",
    "dist",
    "build",
];

fn should_skip_dir(name: &str, is_root: bool) -> bool {
    if is_root {
        return false;
    }
    SKIP_DIRS.iter().any(|s| *s == name)
}

fn collect_rs_files(target: &Path) -> Result<Vec<(String, String)>, String> {
    if !target.exists() {
        return Err(format!("Path not found: {}", target.display()));
    }
    if target.is_file() {
        let content = fs::read_to_string(target)
            .map_err(|e| format!("Failed reading {}: {}", target.display(), e))?;
        let fname = target
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| target.to_string_lossy().to_string());
        return Ok(vec![(fname, content)]);
    }

    let mut paths: Vec<PathBuf> = Vec::new();
    let walker = WalkDir::new(target).into_iter().filter_entry(|e| {
        if e.file_type().is_dir() {
            let name = e.file_name().to_string_lossy();
            !should_skip_dir(&name, e.depth() == 0)
        } else {
            true
        }
    });
    for entry in walker {
        let entry = entry.map_err(|e| format!("Failed walking Rust sources: {}", e))?;
        if entry.file_type().is_symlink() && entry.path().is_dir() {
            return Err(format!("Skipped linked directory: {}", entry.path().display()));
        }
        if !entry.file_type().is_dir() && entry.path().extension().and_then(|s| s.to_str()) == Some("rs") {
            if !entry.file_type().is_file() {
                return Err(format!("Cannot scan non-regular Rust source: {}", entry.path().display()));
            }
            paths.push(entry.into_path());
        }
    }
    paths.sort();

    let mut files = Vec::with_capacity(paths.len());
    for p in paths {
        let rel = p
            .strip_prefix(target)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        let content = fs::read_to_string(&p)
            .map_err(|e| format!("Failed reading {}: {}", rel, e))?;
        files.push((rel, content));
    }
    Ok(files)
}

fn parse_threshold(s: &str) -> Result<Option<Severity>, String> {
    match s.to_lowercase().as_str() {
        "none" => Ok(None),
        "critical" => Ok(Some(Severity::Critical)),
        "high" => Ok(Some(Severity::High)),
        "medium" => Ok(Some(Severity::Medium)),
        "low" => Ok(Some(Severity::Low)),
        other => Err(format!("Invalid --fail-on value: {}", other)),
    }
}

fn write_output(out_path: Option<&str>, content: &str) -> Result<(), String> {
    if let Some(p) = out_path {
        let path = Path::new(p);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed creating parent dirs: {}", e))?;
            }
        }
        fs::write(path, content).map_err(|e| format!("Failed writing {}: {}", p, e))?;
    } else {
        print!("{}", content);
    }
    Ok(())
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
                continue;
            }
            if c == '\\' {
                escaped = true;
                continue;
            }
            if c == '"' {
                in_str = false;
            }
            continue;
        }
        if c == '"' {
            in_str = true;
            continue;
        }
        if c == '#' {
            return &line[..i];
        }
    }
    line
}

/// (is_workspace_manifest, [profile.release] overflow-checks if the key is present)
fn parse_cargo_profile(text: &str) -> (bool, Option<bool>) {
    let mut section = String::new();
    let mut is_workspace = false;
    let mut overflow: Option<bool> = None;
    for raw in text.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            if section == "workspace" || section.starts_with("workspace.") {
                is_workspace = true;
            }
            continue;
        }
        if section != "profile.release" {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "overflow-checks" {
            continue;
        }
        match value.trim() {
            "true" => overflow = Some(true),
            "false" => overflow = Some(false),
            _ => {}
        }
    }
    (is_workspace, overflow)
}

fn release_overflow_checks_enabled(start: &Path) -> bool {
    let mut cur = if start.is_dir() {
        start.to_path_buf()
    } else {
        start.parent().unwrap_or(start).to_path_buf()
    };
    let mut nearest: Option<Option<bool>> = None;
    let mut workspace: Option<Option<bool>> = None;
    for _ in 0..16 {
        let cargo = cur.join("Cargo.toml");
        if cargo.is_file() {
            if let Ok(text) = fs::read_to_string(&cargo) {
                let (is_ws, overflow) = parse_cargo_profile(&text);
                if nearest.is_none() {
                    nearest = Some(overflow);
                }
                if is_ws {
                    workspace = Some(overflow);
                    break;
                }
            }
        }
        if cur.join(".git").is_dir() {
            break;
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent.to_path_buf(),
            _ => break,
        }
    }
    workspace.or(nearest).flatten() == Some(true)
}

fn suppress_sol003_for(root: &Path, files: &[(String, String)]) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for (rel, _) in files {
        let abs = if root.is_file() {
            root.to_path_buf()
        } else if Path::new(rel).is_absolute() {
            PathBuf::from(rel)
        } else {
            root.join(rel)
        };
        if abs.is_file() && release_overflow_checks_enabled(&abs) {
            out.insert(rel.clone());
        }
    }
    out
}

fn usage() -> &'static str {
    "SolGuard Studio v2.0 — Compiled Rust syn 2.0 Full-AST Solana/Anchor Auditor\n\
     Usage:\n\
       solguard-ast scan <path> [--format json|sarif|text|diff] [--fix-preview] [--fail-on critical|high|medium|low|none] [-o FILE]\n\
       solguard-ast scan-stdin [--format json|sarif|text|diff] [--fix-preview] [--fail-on ...]\n\
       solguard-ast graph <path> [-o FILE]\n\
       solguard-ast rules [--format json|text]\n"
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{}", usage());
        return;
    }

    match args[0].as_str() {
        "rules" => {
            let mut fmt = "text".to_string();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--format" && i + 1 < args.len() {
                    fmt = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let catalog = rule_catalog();
            if fmt == "json" {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&catalog).unwrap_or_else(|_| "[]".into())
                );
            } else {
                for r in catalog {
                    println!(
                        "{} [{}] {} ({}) — {}",
                        r.rule_id,
                        r.severity.as_str(),
                        r.name,
                        r.cwe,
                        r.description
                    );
                }
            }
        }
        "graph" => {
            if args.len() < 2 {
                eprintln!("Missing <path>.\n{}", usage());
                process::exit(2);
            }
            let target = Path::new(&args[1]);
            let mut out_path: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                if (args[i] == "-o" || args[i] == "--output") && i + 1 < args.len() {
                    out_path = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let files = match collect_rs_files(target) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    process::exit(2);
                }
            };
            let report = analyze_files(&files);
            let txt = serde_json::to_string_pretty(&report.account_graph).unwrap() + "\n";
            if let Err(e) = write_output(out_path.as_deref(), &txt) {
                eprintln!("Error: {}", e);
                process::exit(2);
            }
        }
        "scan" | "scan-stdin" => {
            let is_stdin = args[0] == "scan-stdin";
            let mut target_path: Option<String> = None;
            let mut fmt = "json".to_string();
            let mut fail_on = "none".to_string();
            let mut out_path: Option<String> = None;
            let mut fix_preview = false;

            let mut i = 1;
            if !is_stdin {
                if args.len() < 2 || args[1].starts_with('-') {
                    eprintln!("Missing <path>.\n{}", usage());
                    process::exit(2);
                }
                target_path = Some(args[1].clone());
                i = 2;
            }
            while i < args.len() {
                match args[i].as_str() {
                    "--format" if i + 1 < args.len() => {
                        fmt = args[i + 1].clone();
                        i += 2;
                    }
                    "--fail-on" if i + 1 < args.len() => {
                        fail_on = args[i + 1].clone();
                        i += 2;
                    }
                    "-o" | "--output" if i + 1 < args.len() => {
                        out_path = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--fix-preview" => {
                        fix_preview = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("Unknown argument: {}", other);
                        process::exit(2);
                    }
                }
            }

            let threshold = match parse_threshold(&fail_on) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    process::exit(2);
                }
            };

            let mut stdin_root: Option<String> = None;
            let files: Vec<(String, String)> = if is_stdin {
                let mut buf = String::new();
                if let Err(e) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("Failed reading stdin: {}", e);
                    process::exit(2);
                }
                let parsed_in: ProjectJsonInput = match serde_json::from_str(&buf) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("Invalid JSON on stdin: {}", e);
                        process::exit(2);
                    }
                };
                stdin_root = parsed_in.source_root.clone();
                parsed_in
                    .files
                    .into_iter()
                    .map(|f| (f.filename, f.source))
                    .collect()
            } else {
                match collect_rs_files(Path::new(target_path.as_ref().unwrap())) {
                    Ok(f) => f,
                    Err(e) => {
                        eprintln!("Error: {}", e);
                        process::exit(2);
                    }
                }
            };

            let suppress = if is_stdin {
                stdin_root
                    .as_ref()
                    .map(|root| suppress_sol003_for(Path::new(root), &files))
                    .unwrap_or_default()
            } else {
                suppress_sol003_for(Path::new(target_path.as_ref().unwrap()), &files)
            };
            let report = analyze_files_with(&files, &suppress);
            let rendered = match fmt.as_str() {
                "json" => serde_json::to_string_pretty(&report).unwrap() + "\n",
                "sarif" => serde_json::to_string_pretty(&render_sarif(&report)).unwrap() + "\n",
                "text" => render_text(&report, fix_preview),
                "diff" => render_diff(&report),
                other => {
                    eprintln!("Unknown format: {}", other);
                    process::exit(2);
                }
            };

            if let Err(e) = write_output(out_path.as_deref(), &rendered) {
                eprintln!("Error: {}", e);
                process::exit(2);
            }

            if let Some(min_sev) = threshold {
                if report.files_scanned.is_empty()
                    || !report.parse_warnings.is_empty()
                    || report.sol003_suppressed > 0
                    || report
                    .findings
                    .iter()
                    .any(|f| f.severity.rank() >= min_sev.rank())
                {
                    process::exit(1);
                }
            }
        }
        other => {
            eprintln!("Unknown command: {}\n{}", other, usage());
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_profile_workspace_overrides_dev_profile() {
        let workspace = "[workspace]\nmembers = [\"programs/*\"]\n\n[profile.release]\noverflow-checks = true\n";
        assert_eq!(parse_cargo_profile(workspace), (true, Some(true)));
        let disabled = "[profile.release]\noverflow-checks = false # keep wraps\n";
        assert_eq!(parse_cargo_profile(disabled), (false, Some(false)));
        let dev_only = "[profile.dev]\noverflow-checks = true\n";
        assert_eq!(parse_cargo_profile(dev_only), (false, None));
        let commented = "[profile.release]\n# overflow-checks = true\noverflow-checks = false\n";
        assert_eq!(parse_cargo_profile(commented).1, Some(false));
    }

    fn rules_in(src: &str) -> Vec<String> {
        let r = analyze_files(&[("lib.rs".into(), src.into())]);
        let mut ids: Vec<String> = r.findings.into_iter().map(|f| f.rule_id).collect();
        ids.sort();
        ids.dedup();
        ids
    }

    #[test]
    fn test_sol003_compound_sub_assign() {
        let vuln = r#"
use anchor_lang::prelude::*;
#[program]
pub mod arith_insecure {
    use super::*;
    pub fn withdraw(ctx: Context<UpdateBal>, amount: u64) -> Result<()> {
        ctx.accounts.vault.balance -= amount;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct UpdateBal<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub balance: u64 }
"#;
        assert_eq!(rules_in(vuln), vec!["SOL-003"]);
    }

    #[test]
    fn test_sol006_still_still_vs_force_defund() {
        let still_still = r#"
use anchor_lang::prelude::*;
use std::io::Write;
use std::ops::DerefMut;
#[program]
pub mod closing_accounts_insecure_still_still {
    use super::*;
    pub fn close(ctx: Context<Close>) -> ProgramResult {
        let account = ctx.accounts.account.to_account_info();
        **account.lamports.borrow_mut() = 0;
        let mut data = account.try_borrow_mut_data()?;
        let dst: &mut [u8] = &mut data;
        let mut cursor = std::io::Cursor::new(dst);
        cursor.write_all(&anchor_lang::__private::CLOSED_ACCOUNT_DISCRIMINATOR).unwrap();
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Close<'info> {
    account: Account<'info, Data>,
    /// CHECK: dest
    destination: AccountInfo<'info>,
}
#[account]
pub struct Data { data: u64 }
"#;
        assert!(rules_in(still_still).contains(&"SOL-006".to_string()));

        let with_force_defund = format!(
            "{}\n{}",
            still_still,
            r#"
pub fn force_defund(ctx: Context<Close>) -> ProgramResult {
    let discriminator = [0u8; 8];
    if discriminator != CLOSED_ACCOUNT_DISCRIMINATOR {
        return Err(ProgramError::InvalidAccountData);
    }
    **ctx.accounts.account.to_account_info().lamports.borrow_mut() = 0;
    Ok(())
}
"#
        );
        assert!(!rules_in(&with_force_defund).contains(&"SOL-006".to_string()));
    }

    #[test]
    fn test_sol010_shared_pda_signer() {
        let pda_share = r#"
use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount};
#[program]
pub mod pda_sharing_insecure {
    use super::*;
    pub fn withdraw_tokens(ctx: Context<WithdrawTokens>) -> ProgramResult {
        let amount = ctx.accounts.vault.amount;
        let seeds = &[ctx.accounts.pool.mint.as_ref(), &[ctx.accounts.pool.bump]];
        token::transfer(ctx.accounts.transfer_ctx().with_signer(&[seeds]), amount)
    }
}
#[derive(Accounts)]
pub struct WithdrawTokens<'info> {
    #[account(has_one = vault, has_one = withdraw_destination)]
    pool: Account<'info, TokenPool>,
    vault: Account<'info, TokenAccount>,
    withdraw_destination: Account<'info, TokenAccount>,
    authority: Signer<'info>,
    token_program: Program<'info, Token>,
}
"#;
        assert_eq!(rules_in(pda_share), vec!["SOL-010"]);
    }

    #[test]
    fn test_sol011_duplicate_mutable_accounts() {
        let dup_vuln = r#"
use anchor_lang::prelude::*;
#[program]
pub mod dup_vuln {
    use super::*;
    pub fn update(ctx: Context<Update>, a: u64, b: u64) -> ProgramResult {
        let user_a = &mut ctx.accounts.user_a;
        let user_b = &mut ctx.accounts.user_b;
        user_a.data = a;
        user_b.data = b;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Update<'info> {
    user_a: Account<'info, User>,
    user_b: Account<'info, User>,
}
#[account]
pub struct User { data: u64 }
"#;
        assert_eq!(rules_in(dup_vuln), vec!["SOL-011"]);

        let dup_safe = dup_vuln.replace(
            "user_a: Account<'info, User>,",
            "#[account(constraint = user_a.key() != user_b.key())]\n    user_a: Account<'info, User>,",
        );
        assert!(rules_in(&dup_safe).is_empty());
    }

    #[test]
    fn test_sol012_reinitialization_and_sol013_sysvar() {
        let init_vuln = r#"
use anchor_lang::prelude::*;
#[program]
pub mod init_vuln {
    use super::*;
    pub fn initialize(ctx: Context<Initialize>) -> ProgramResult {
        let mut user = User::try_from_slice(&ctx.accounts.user.data.borrow()).unwrap();
        user.authority = ctx.accounts.authority.key();
        let mut storage = ctx.accounts.user.try_borrow_mut_data()?;
        user.serialize(storage.deref_mut()).unwrap();
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Initialize<'info> {
    /// CHECK: raw
    user: AccountInfo<'info>,
    authority: Signer<'info>,
}
"#;
        assert_eq!(rules_in(init_vuln), vec!["SOL-012"]);

        let sysvar_vuln = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct CheckSysvar<'info> {
    /// CHECK: missing Sysvar type
    rent: AccountInfo<'info>,
}
"#;
        assert_eq!(rules_in(sysvar_vuln), vec!["SOL-013"]);
    }

    #[test]
    fn test_inline_attr_and_compact_arith_fix_previews() {
        let src = r#"
use anchor_lang::prelude::*;
#[program]
pub mod m {
    use super::*;
    pub fn f(ctx: Context<U>, d: u64) -> Result<()> { ctx.accounts.vault.balance /= d; Ok(()) }
}
#[derive(Accounts)]
pub struct U<'info> {
    #[account(mut)] pub vault: Account<'info, V>,
    #[account(mut, has_one = authority)] pub a: Account<'info, Pair>,
    #[account(mut, has_one = authority)] pub b: Account<'info, Pair>,
    #[account(mut)] pub rent: AccountInfo<'info>,
    pub authority: Signer<'info>,
}
#[account]
pub struct V { pub authority: Pubkey, pub balance: u64 }
#[account]
pub struct Pair { pub authority: Pubkey, pub data: u64 }
"#;
        let rep = analyze_files(&[("inline.rs".into(), src.into())]);
        let sol002 = rep.findings.iter().find(|f| f.rule_id == "SOL-002").expect("SOL-002");
        assert_eq!(sol002.fix_preview.matches("#[account(").count(), 2, "must merge inline #[account] without duplicating it: {}", sol002.fix_preview);
        assert!(sol002.fix_preview.contains("has_one = authority)] pub vault:"));

        let sol011 = rep.findings.iter().find(|f| f.rule_id == "SOL-011").expect("SOL-011");
        assert_eq!(sol011.fix_preview.matches("#[account(").count(), 2, "must merge inline #[account] on SOL-011: {}", sol011.fix_preview);
        assert!(sol011.fix_preview.contains("constraint = a.key() != b.key()"));

        let sol013 = rep.findings.iter().find(|f| f.rule_id == "SOL-013").expect("SOL-013");
        assert!(sol013.fix_preview.contains("#[account(mut)] pub rent: Sysvar<'info, Rent>,"));

        let sol003 = rep.findings.iter().find(|f| f.rule_id == "SOL-003").expect("SOL-003");
        assert!(
            sol003.fix_preview.contains("{ ctx.accounts.vault.balance = ctx.accounts.vault.balance.checked_div(d).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?; Ok(()) }"),
            "compact checked_div diff malformed: {}",
            sol003.fix_preview
        );
    }

    #[test]
    fn test_self_named_authority_has_one_is_not_emitted() {
        let src = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpdateAuth<'info> {
    #[account(mut)]
    pub authority: Account<'info, AuthState>,
}
#[account]
pub struct AuthState { pub authority: Pubkey }
"#;
        let rep = analyze_files(&[("auth.rs".into(), src.into())]);
        let sol002 = rep
            .findings
            .iter()
            .find(|f| f.rule_id == "SOL-002" && f.title.contains("UpdateAuth.authority"))
            .expect("SOL-002 on UpdateAuth.authority");
        assert_eq!(sol002.confidence, "LOW");
        assert!(
            sol002.fix_preview.is_empty(),
            "self has_one must not be offered: {}",
            sol002.fix_preview
        );
        assert!(!sol002.fix.contains("has_one = authority"));
    }
}
