use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }

    pub fn weight(&self) -> i32 {
        match self {
            Severity::Critical => 28,
            Severity::High => 18,
            Severity::Medium => 10,
            Severity::Low => 4,
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Severity::Critical => 4,
            Severity::High => 3,
            Severity::Medium => 2,
            Severity::Low => 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMeta {
    pub rule_id: String,
    pub severity: Severity,
    pub name: String,
    pub category: String,
    pub cwe: String,
    pub description: String,
    pub remediation: String,
}

pub fn rule_catalog() -> Vec<RuleMeta> {
    vec![
        RuleMeta {
            rule_id: "SOL-001".into(),
            severity: Severity::Critical,
            name: "Missing Signer Verification".into(),
            category: "Access Control".into(),
            cwe: "CWE-862".into(),
            description: "Privileged account (`authority`/`admin`/`owner`/`signer`/`payer`) declared as raw `AccountInfo`/`UncheckedAccount` without `Signer<'info>` or `#[account(signer)]`.".into(),
            remediation: "Use `Signer<'info>` or `#[account(signer)]` to enforce Ed25519 signature verification.".into(),
        },
        RuleMeta {
            rule_id: "SOL-002".into(),
            severity: Severity::Critical,
            name: "Missing Ownership / `has_one` Constraint".into(),
            category: "Access Control".into(),
            cwe: "CWE-285".into(),
            description: "Mutable `Account<'info, T>` lacks `has_one`, `seeds`, `constraint`, `address`, `init`, or sibling RBAC signer binding.".into(),
            remediation: "Bind mutable state accounts with `has_one = authority`, canonical `seeds = [...], bump`, or an explicit signer equality `constraint`.".into(),
        },
        RuleMeta {
            rule_id: "SOL-003".into(),
            severity: Severity::High,
            name: "Unchecked Financial Arithmetic".into(),
            category: "Arithmetic".into(),
            cwe: "CWE-190".into(),
            description: "Raw `+`, `-`, `*`, `/`, `+=`, `-=`, `*=`, `/=` arithmetic on financial state variables wraps silently in Solana SBF release builds unless checked.".into(),
            remediation: "Use `.checked_add()`, `.checked_sub()`, `.checked_mul()`, `.checked_div()` and enable `overflow-checks = true` in `Cargo.toml`.".into(),
        },
        RuleMeta {
            rule_id: "SOL-004".into(),
            severity: Severity::High,
            name: "Arbitrary CPI / Program Spoofing".into(),
            category: "CPI Security".into(),
            cwe: "CWE-345".into(),
            description: "Untyped program `AccountInfo`/`UncheckedAccount` without `address = ...`, or raw `invoke()`/`invoke_signed()` bypassing typed `Program<'info, T>` verification.".into(),
            remediation: "Use typed `Program<'info, T>` or `Interface<'info, TokenInterface>` and Anchor `CpiContext::new`.".into(),
        },
        RuleMeta {
            rule_id: "SOL-005".into(),
            severity: Severity::High,
            name: "Non-Canonical PDA Derivation".into(),
            category: "PDA Security".into(),
            cwe: "CWE-330".into(),
            description: "`Pubkey::create_program_address` called without `find_program_address`, allowing non-canonical bump seeds and duplicate PDAs.".into(),
            remediation: "Use `#[account(seeds = [...], bump)]` or `Pubkey::find_program_address` and store the canonical bump.".into(),
        },
        RuleMeta {
            rule_id: "SOL-006".into(),
            severity: Severity::Medium,
            name: "Unsafe Manual Account Closure (Revival Attack)".into(),
            category: "Account Lifecycle".into(),
            cwe: "CWE-672".into(),
            description: "Manual `lamports.borrow_mut() = 0` without Anchor `close = ...`, modern `assign(&system_program) + realloc(0)`, or a `force_defund` discriminator guard allows same-transaction revival.".into(),
            remediation: "Use Anchor `#[account(mut, close = destination)]` or pair `assign(&system_program::ID)` with `realloc(0, false)`.".into(),
        },
        RuleMeta {
            rule_id: "SOL-007".into(),
            severity: Severity::Medium,
            name: "Missing `/// CHECK:` Safety Invariant".into(),
            category: "Account Validation".into(),
            cwe: "CWE-20".into(),
            description: "`AccountInfo` or `UncheckedAccount` bypasses Anchor type/owner validation without an Anchor `/// CHECK:` doc comment.".into(),
            remediation: "Prefer typed `Account<'info, T>`, `Signer<'info>`, or `Program<'info, P>`; otherwise document and verify safety invariants with `/// CHECK:`.".into(),
        },
        RuleMeta {
            rule_id: "SOL-008".into(),
            severity: Severity::High,
            name: "Token-2022 Unsafe Extension or Unvalidated Program CPI".into(),
            category: "Token-2022".into(),
            cwe: "CWE-284".into(),
            description: "Unvalidated `TransferHook` / `PermanentDelegate` extension authority or Token-2022 CPI (`mint_to`, `transfer_checked`, etc.) without `Program<'info, Token2022>` / `Interface<'info, TokenInterface>`.".into(),
            remediation: "Validate extension authorities with `require!`/`require_keys_eq!` and type token programs as `Interface<'info, TokenInterface>` or `Program<'info, Token2022>`.".into(),
        },
        RuleMeta {
            rule_id: "SOL-009".into(),
            severity: Severity::High,
            name: "Unsafe CPI Signer Propagation".into(),
            category: "CPI Security".into(),
            cwe: "CWE-269".into(),
            description: "`CpiContext::new_with_signer` / `invoke_signed` targeting an untyped program account, using caller-supplied seed/bump parameters, or omitting a canonical bump.".into(),
            remediation: "Target typed `Program<'info, T>` and derive PDA signer seeds from stored canonical bumps bound by `#[account(seeds = [...], bump = ...)]`.".into(),
        },
        RuleMeta {
            rule_id: "SOL-010".into(),
            severity: Severity::High,
            name: "PDA Missing Canonical Bump, Seed Collision, or Shared Signer".into(),
            category: "PDA Security".into(),
            cwe: "CWE-345".into(),
            description: "`seeds = [...]` declared without `bump`, duplicate unscoped PDA seeds across accounts, or shared unscoped PDA signer seeds (e.g. pool mint without destination/authority scoping).".into(),
            remediation: "Enforce `#[account(seeds = [..., authority.key().as_ref()], bump = acct.bump)]` and scope signer seeds to the unique owner/destination.".into(),
        },
        RuleMeta {
            rule_id: "SOL-011".into(),
            severity: Severity::High,
            name: "Duplicate Mutable Accounts".into(),
            category: "Account Aliasing".into(),
            cwe: "CWE-362".into(),
            description: "Multiple mutable `Account<'info, T>` parameters of the same state type lack an aliasing guard (`a.key() != b.key()` or distinct PDA seeds/addresses), allowing the caller to pass the same account twice.".into(),
            remediation: "Add `#[account(constraint = acct_a.key() != acct_b.key() @ ErrorCode::DuplicateAccount)]` or `require_keys_neq!`.".into(),
        },
        RuleMeta {
            rule_id: "SOL-012".into(),
            severity: Severity::Critical,
            name: "Re-Initialization / Missing Initialization Guard".into(),
            category: "Account Lifecycle".into(),
            cwe: "CWE-665".into(),
            description: "Account is initialized via raw `try_from_slice`+`serialize` on untyped `AccountInfo` or `#[account(init_if_needed)]` without checking an `is_initialized` / discriminator guard, allowing attacker state overwrite.".into(),
            remediation: "Use Anchor `#[account(init, payer = ..., space = ...)]` or explicitly verify `!account.is_initialized` before writing state.".into(),
        },
        RuleMeta {
            rule_id: "SOL-013".into(),
            severity: Severity::High,
            name: "Unverified Sysvar Account Spoofing".into(),
            category: "Account Validation".into(),
            cwe: "CWE-290".into(),
            description: "Sysvar account (`rent`, `clock`, `slot_hashes`, `instructions`, `stake_history`, `epoch_schedule`) passed as raw `AccountInfo`/`UncheckedAccount` without `Sysvar<'info, T>`, `address = ...`, or `check_id`.".into(),
            remediation: "Replace with `Sysvar<'info, Rent>` (or `Clock`, etc.) or `#[account(address = anchor_lang::solana_program::sysvar::...::ID)]`.".into(),
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPath {
    pub instruction: Option<String>,
    pub accounts_struct: Option<String>,
    pub vulnerable_field: Option<String>,
    pub missing_constraint: String,
    pub exploit_steps: Vec<String>,
    pub impact: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub file: String,
    pub snippet: String,
    pub root_cause: String,
    pub fix: String,
    pub fix_preview: String,
    pub confidence: String,
    pub attack_path: AttackPath,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountFieldNode {
    pub name: String,
    pub ty: String,
    pub line: usize,
    pub is_mut: bool,
    pub is_signer: bool,
    pub is_unchecked: bool,
    pub has_check_comment: bool,
    pub constraints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstraintEdge {
    pub from_struct: String,
    pub from_field: String,
    pub kind: String,
    pub to_target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountStructNode {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub fields: Vec<AccountFieldNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstructionNode {
    pub name: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub context_struct: Option<String>,
    pub is_program_instruction: bool,
    pub cpi_calls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountGraph {
    pub structs: Vec<AccountStructNode>,
    pub instructions: Vec<InstructionNode>,
    pub edges: Vec<ConstraintEdge>,
}

fn skip_false(v: &bool) -> bool {
    !*v
}

fn skip_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressedLocation {
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub engine: String,
    pub engine_version: String,
    pub filename: String,
    pub files_scanned: Vec<String>,
    pub lines_scanned: usize,
    pub security_score: Option<i32>,
    pub grade: String,
    pub counts: BTreeMap<String, usize>,
    pub total_findings: usize,
    pub findings: Vec<Finding>,
    pub parse_warnings: Vec<String>,
    pub account_graph: AccountGraph,
    /// At least one scanned file sits in a crate whose effective
    /// `[profile.release] overflow-checks` is true. Omitted when false.
    #[serde(default, skip_serializing_if = "skip_false")]
    pub release_overflow_checks: bool,
    /// SOL-003 hits removed because release overflow-checks already abort the wrap.
    #[serde(default, skip_serializing_if = "skip_zero")]
    pub sol003_suppressed: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sol003_suppressed_locations: Vec<SuppressedLocation>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProjectFileInput {
    pub filename: String,
    pub source: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProjectJsonInput {
    pub files: Vec<ProjectFileInput>,
    /// On-disk root used to resolve each relative filename against Cargo.toml.
    /// In-memory snippets omit this and keep every SOL-003.
    #[serde(default)]
    pub source_root: Option<String>,
}
