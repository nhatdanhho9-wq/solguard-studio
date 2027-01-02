use crate::model::{rule_catalog, AuditReport};
use serde_json::{json, Value};

fn suppression_notice(report: &AuditReport) -> String {
    format!(
        "REVIEW — SOL-003 suppressed: {}. Release overflow-checks prevent wraparound but arithmetic can still panic. Use checked arithmetic.",
        report.sol003_suppressed
    )
}

pub fn render_sarif(report: &AuditReport) -> Value {
    let rules: Vec<Value> = rule_catalog()
        .into_iter()
        .map(|r| {
            json!({
                "id": r.rule_id,
                "name": r.name,
                "shortDescription": { "text": r.name },
                "fullDescription": { "text": r.description },
                "help": {
                    "text": r.remediation,
                    "markdown": format!("**Remediation:** {}", r.remediation)
                },
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": {
                    "category": r.category,
                    "cwe": r.cwe,
                    "severity": r.severity.as_str(),
                    "tags": ["security", "solana", "anchor", r.cwe]
                }
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": {
                    "text": format!("{} — {} Fix: {}", f.title, f.root_cause, f.fix)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file },
                        "region": {
                            "startLine": f.line.max(1),
                            "startColumn": f.col.max(1),
                            "endLine": f.end_line.max(f.line.max(1)),
                            "snippet": { "text": f.snippet }
                        }
                    }
                }],
                "properties": {
                    "severity": f.severity.as_str(),
                    "confidence": f.confidence,
                    "fix_preview": f.fix_preview,
                    "attack_path": f.attack_path
                }
            })
        })
        .collect();

    let mut sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SolGuard Studio (Rust syn AST)",
                    "version": report.engine_version,
                    "informationUri": "https://github.com/nhatdanhho9-wq/solguard-studio",
                    "rules": rules
                }
            },
            "results": results
        }]
    });
    let run = &mut sarif["runs"][0];
    run["properties"] = json!({"sol003_suppressed": report.sol003_suppressed});
    let incomplete = report.files_scanned.is_empty() || !report.parse_warnings.is_empty();
    let mut notices = Vec::new();
    if report.sol003_suppressed > 0 {
        notices.push(json!({"level": "warning", "message": {"text": suppression_notice(report)}}));
    }
    if incomplete {
        notices.push(json!({
            "level": "warning",
            "message": {"text": "REVIEW — Incomplete scan. Check file coverage and parse warnings."}
        }));
    }
    if !notices.is_empty() {
        run["invocations"] = json!([{
            "executionSuccessful": !incomplete,
            "toolExecutionNotifications": notices
        }]);
    }
    sarif
}

pub fn render_text(report: &AuditReport, show_diff: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "SolGuard Studio v{} [{}]\n",
        report.engine_version, report.engine
    ));
    let incomplete = report.files_scanned.is_empty() || !report.parse_warnings.is_empty();
    let score = if incomplete || report.sol003_suppressed > 0 {
        "Review required".to_string()
    } else {
        format!("{}/100 ({})", report.security_score, report.grade)
    };
    out.push_str(&format!(
        "Files: {} | LOC: {} | Score: {} | Findings: {}\n",
        report.files_scanned.len(), report.lines_scanned, score, report.total_findings
    ));
    if report.sol003_suppressed > 0 {
        out.push_str(&format!("{}\n", suppression_notice(report)));
        for loc in &report.sol003_suppressed_locations {
            out.push_str(&format!("  {}:{}\n", loc.file, loc.line));
        }
    }
    if !report.parse_warnings.is_empty() {
        out.push_str(&format!("Parse warnings: {}\n", report.parse_warnings.len()));
    }
    if incomplete {
        out.push_str("REVIEW: incomplete scan.\n");
    }
    if report.findings.is_empty() {
        if !incomplete && report.sol003_suppressed == 0 {
            out.push_str("PASS: 0 security findings detected.\n");
        }
        return out;
    }
    out.push('\n');
    for f in &report.findings {
        out.push_str(&format!(
            "[{}] {} {}:{} — {}\n",
            f.rule_id,
            f.severity.as_str(),
            f.file,
            f.line,
            f.title
        ));
        if !f.snippet.is_empty() {
            out.push_str(&format!("  Code: {}\n", f.snippet));
        }
        out.push_str(&format!("  Why:  {}\n", f.root_cause));
        out.push_str(&format!("  Fix:  {}\n", f.fix));
        if show_diff && !f.fix_preview.is_empty() {
            out.push_str("  Patch Preview:\n");
            for dl in f.fix_preview.lines() {
                out.push_str("    ");
                out.push_str(dl);
                out.push('\n');
            }
        }
        out.push('\n');
    }
    out
}

pub fn render_diff(report: &AuditReport) -> String {
    let mut out = String::new();
    for f in &report.findings {
        if !f.fix_preview.is_empty() {
            out.push_str(&format!("# [{}] {} ({}:{})\n", f.rule_id, f.title, f.file, f.line));
            out.push_str(&f.fix_preview);
            out.push('\n');
        }
    }
    out
}
