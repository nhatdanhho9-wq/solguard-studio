import * as cp from "child_process";
import * as fs from "fs";
import * as http from "http";
import * as https from "https";
import * as path from "path";

export interface AttackPathInfo {
  rule_id: string;
  severity: string;
  location: string;
  instruction?: string | null;
  accounts_struct?: string | null;
  vulnerable_field?: string | null;
  target_label?: string;
  constraint_category: string;
  missing_constraint: string;
  exploit_steps: string[];
  state_impact: string;
  mitigation: string;
}

export interface PatchSuggestion {
  rule_id: string;
  file: string;
  line: number;
  start_line: number;
  end_line: number;
  original_lines: string[];
  patched_lines: string[];
  unified_diff: string;
  github_suggestion: string;
  confidence: string;
  summary: string;
  attack_path: AttackPathInfo;
}

export interface SolGuardFinding {
  rule_id: string;
  severity: string;
  title: string;
  file: string;
  line: number;
  snippet: string;
  root_cause: string;
  fix: string;
  patch?: PatchSuggestion;
}

export interface SolGuardReport {
  engine?: string;
  security_score: number;
  grade: string;
  total_findings: number;
  lines_scanned: number;
  files_scanned: string[];
  counts: Record<string, number>;
  findings: SolGuardFinding[];
}

function hasAuditorModules(dir: string): boolean {
  return (
    fs.existsSync(path.join(dir, "auditor.py")) &&
    fs.existsSync(path.join(dir, "patch_suggester.py")) &&
    fs.existsSync(path.join(dir, "rust_engine_bridge.py")) &&
    fs.existsSync(path.join(dir, "rust_ast.py"))
  );
}

export function resolveSolGuardDir(configuredDir: string, extensionPath: string, workspaceRoot?: string): string {
  // Explicit cliDir, then the open workspace, then the copy bundled in the VSIX.
  const candidates = [
    configuredDir,
    workspaceRoot || "",
    workspaceRoot ? path.join(workspaceRoot, "solguard-studio") : "",
    extensionPath,
    path.resolve(extensionPath, ".."),
    "/workspace/solguard-studio",
  ].filter(Boolean);

  for (const dir of candidates) {
    if (hasAuditorModules(dir)) {
      return dir;
    }
  }
  return candidates[0] || process.cwd();
}

export function runSolGuardScan(
  targetPath: string,
  pythonPath: string,
  solguardDir: string,
  engine: string = "auto",
  sourceOverride?: string
): Promise<SolGuardReport> {
  return new Promise((resolve, reject) => {
    const useStdin = typeof sourceOverride === "string";
    const helperCode = [
      "import json, os, pathlib, sys",
      "sg_dir, target, eng, use_stdin = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == '1'",
      "sys.path.insert(0, sg_dir)",
      "from auditor import audit_anchor_project, audit_anchor_source",
      "from patch_suggester import suggest_patch",
      "src_override = sys.stdin.read() if use_stdin else None",
      "rel_name = os.path.basename(target) or 'lib.rs'",
      "report = None",
      "if eng in ('rust', 'rust-syn', 'auto'):",
      "    try:",
      "        from rust_engine_bridge import audit_source_with_rust_engine, audit_with_rust_engine, find_rust_engine_bin",
      "        if find_rust_engine_bin():",
      "            report = audit_source_with_rust_engine(src_override, rel_name) if use_stdin else audit_with_rust_engine(target, fmt='json')",
      "            report.setdefault('engine', 'solguard-ast-rust-syn-2.0')",
      "        elif eng in ('rust', 'rust-syn'):",
      "            raise RuntimeError('Compiled solguard-ast binary not found')",
      "    except Exception:",
      "        if eng in ('rust', 'rust-syn'):",
      "            raise",
      "if report is None:",
      "    report = audit_anchor_source(src_override, rel_name) if use_stdin else audit_anchor_project(target)",
      "    report.setdefault('engine', 'python-stdlib')",
      "report.setdefault('total_findings', len(report.get('findings', [])))",
      "cache = {rel_name: src_override} if use_stdin else {}",
      "for f in report.get('findings', []):",
      "    rel = str(f.get('file') or report.get('filename') or rel_name)",
      "    if rel not in cache:",
      "        if use_stdin:",
      "            cache[rel] = src_override",
      "        else:",
      "            p = target if os.path.isfile(target) else os.path.join(target, rel)",
      "            cache[rel] = pathlib.Path(p).read_text(encoding='utf-8', errors='replace') if os.path.isfile(p) else ''",
      "    f['patch'] = suggest_patch(cache[rel], f)",
      "print(json.dumps(report, ensure_ascii=False))",
    ].join("\n");

    const child = cp.execFile(
      pythonPath,
      ["-c", helperCode, solguardDir, targetPath, engine, useStdin ? "1" : "0"],
      { maxBuffer: 16 * 1024 * 1024, timeout: 30000 },
      (err, stdout, stderr) => {
        if (err) {
          reject(new Error(`SolGuard scan failed: ${stderr || err.message}`));
          return;
        }
        try {
          const parsed = JSON.parse(stdout) as SolGuardReport;
          resolve(parsed);
        } catch (parseErr) {
          reject(new Error(`Failed to parse SolGuard JSON output: ${String(parseErr)}`));
        }
      }
    );
    if (useStdin && child.stdin) {
      child.stdin.end(sourceOverride);
    }
  });
}

export function requestGpuTriage(
  baseUrl: string,
  finding: SolGuardFinding,
  sourceContext: string
): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const target = new URL("/triage", baseUrl);
    const body = JSON.stringify({
      rule_id: finding.rule_id,
      severity: finding.severity,
      title: finding.title,
      file: finding.file,
      line: finding.line,
      snippet: finding.snippet,
      root_cause: finding.root_cause,
      fix: finding.fix,
      source_context: sourceContext,
    });

    const transport = target.protocol === "https:" ? https : http;
    const defaultPort = target.protocol === "https:" ? 443 : 80;
    const req = transport.request(
      {
        hostname: target.hostname,
        port: Number(target.port) || defaultPort,
        path: target.pathname + target.search,
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(body),
        },
        timeout: 45000,
      },
      (res) => {
        let chunks = "";
        res.on("data", (d) => (chunks += String(d)));
        res.on("end", () => {
          try {
            resolve(JSON.parse(chunks) as Record<string, unknown>);
          } catch {
            reject(new Error(`Invalid JSON from GPU triage (${res.statusCode}): ${chunks.slice(0, 300)}`));
          }
        });
      }
    );
    req.on("error", reject);
    req.on("timeout", () => {
      req.destroy(new Error("GPU triage request timed out"));
    });
    req.write(body);
    req.end();
  });
}
