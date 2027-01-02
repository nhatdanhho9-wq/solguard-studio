import * as cp from "child_process";
import * as fs from "fs";
import * as http from "http";
import * as https from "https";
import * as os from "os";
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
  scan_seq?: number;
}

export interface SolGuardReport {
  engine?: string;
  rust_bin?: string;
  security_score: number | null;
  grade: string;
  total_findings: number;
  sol003_suppressed?: number;
  sol003_suppressed_reason?: string | null;
  sol003_suppressed_locations?: unknown[];
  parse_warnings?: string[];
  scope_warnings?: string[];
  review_warnings?: string[];
  review_required?: boolean;
  scope_confirmed?: boolean;
  status?: string;
  repo?: {
    truncated?: boolean;
    scope_warnings?: string[];
  };
  file_sources?: Record<string, string>;
  lines_scanned: number;
  files_scanned: string[];
  counts: Record<string, number>;
  findings: SolGuardFinding[];
}

export type GpuTargetKind = "local-direct" | "local-studio" | "remote-direct" | "remote-studio";

export interface GpuTriageTarget {
  configuredUrl: string;
  requestUrl: string;
  origin: string;
  hostLabel: string;
  endpointPath: string;
  isLoopback: boolean;
  isRemote: boolean;
  isStudioProxy: boolean;
  kind: GpuTargetKind;
  scopeCode: "nearby_lines" | "full_file";
  scopeShort: string;
  scopeDescription: string;
  titlePrefix: string;
  panelTitlePrefix: string;
  actionLabel: string;
  confirmButton: string;
  valid: boolean;
}

export function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return (
    normalized === "localhost" ||
    normalized === "::1" ||
    normalized === "127.0.0.1" ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(normalized)
  );
}

export function describeGpuTriageTarget(baseUrl: string): GpuTriageTarget {
  const configuredUrl = (baseUrl || "http://127.0.0.1:8100").trim() || "http://127.0.0.1:8100";
  let parsed: URL;
  try {
    parsed = new URL(configuredUrl);
  } catch {
    return {
      configuredUrl,
      requestUrl: configuredUrl,
      origin: configuredUrl,
      hostLabel: configuredUrl,
      endpointPath: "",
      isLoopback: false,
      isRemote: true,
      isStudioProxy: false,
      kind: "remote-direct",
      scopeCode: "nearby_lines",
      scopeShort: "nearby lines",
      scopeDescription: "selected finding and nearby source lines (±12 lines)",
      titlePrefix: "SolGuard GPU AI Triage",
      panelTitlePrefix: "SolGuard GPU Triage",
      actionLabel: "GPU AI Triage",
      confirmButton: "Send to GPU Server",
      valid: false,
    };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    const fallbackHost = `${parsed.hostname}${parsed.port ? `:${parsed.port}` : ""}`;
    return {
      configuredUrl,
      requestUrl: configuredUrl,
      origin: `${parsed.protocol}//${fallbackHost}`,
      hostLabel: fallbackHost || configuredUrl,
      endpointPath: parsed.pathname || "",
      isLoopback: false,
      isRemote: true,
      isStudioProxy: false,
      kind: "remote-direct",
      scopeCode: "nearby_lines",
      scopeShort: "nearby lines",
      scopeDescription: "selected finding and nearby source lines (±12 lines)",
      titlePrefix: "SolGuard GPU AI Triage",
      panelTitlePrefix: "SolGuard GPU Triage",
      actionLabel: "GPU AI Triage",
      confirmButton: "Send to GPU Server",
      valid: false,
    };
  }

  const isLoopback = isLoopbackHost(parsed.hostname);
  const isRemote = !isLoopback;
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  const isStudioProxy = cleanPath.endsWith("/api/gpu-triage");
  const endpointPath = isStudioProxy ? cleanPath : "/triage";
  const hostLabel = `${parsed.hostname}${parsed.port ? `:${parsed.port}` : ""}`;
  const origin = `${parsed.protocol}//${hostLabel}`;
  const requestUrl = isStudioProxy ? `${origin}${cleanPath}${parsed.search}` : `${origin}/triage`;

  if (isRemote && isStudioProxy) {
    return {
      configuredUrl,
      requestUrl,
      origin,
      hostLabel,
      endpointPath,
      isLoopback,
      isRemote,
      isStudioProxy,
      kind: "remote-studio",
      scopeCode: "full_file",
      scopeShort: "full file",
      scopeDescription: "selected finding and the full audited source file",
      titlePrefix: "SolGuard Remote Server GPU AI Triage",
      panelTitlePrefix: "SolGuard Remote GPU Triage",
      actionLabel: "Remote Server GPU AI Triage",
      confirmButton: "Send Full File to Remote Server",
      valid: true,
    };
  }
  if (isRemote) {
    return {
      configuredUrl,
      requestUrl,
      origin,
      hostLabel,
      endpointPath,
      isLoopback,
      isRemote,
      isStudioProxy,
      kind: "remote-direct",
      scopeCode: "nearby_lines",
      scopeShort: "nearby lines",
      scopeDescription: "selected finding and nearby source lines (±12 lines)",
      titlePrefix: "SolGuard Remote GPU AI Triage",
      panelTitlePrefix: "SolGuard Remote GPU Triage",
      actionLabel: "Remote GPU AI Triage",
      confirmButton: "Send Snippet to Remote Server",
      valid: true,
    };
  }
  if (isStudioProxy) {
    return {
      configuredUrl,
      requestUrl,
      origin,
      hostLabel,
      endpointPath,
      isLoopback,
      isRemote,
      isStudioProxy,
      kind: "local-studio",
      scopeCode: "full_file",
      scopeShort: "full file",
      scopeDescription: "selected finding and the full audited source file",
      titlePrefix: "SolGuard Server GPU AI Triage",
      panelTitlePrefix: "SolGuard Server GPU Triage",
      actionLabel: "Server GPU AI Triage",
      confirmButton: "Send Full File to Server GPU",
      valid: true,
    };
  }
  return {
    configuredUrl,
    requestUrl,
    origin,
    hostLabel,
    endpointPath,
    isLoopback,
    isRemote,
    isStudioProxy,
    kind: "local-direct",
    scopeCode: "nearby_lines",
    scopeShort: "nearby lines",
    scopeDescription: "selected finding and nearby source lines (±12 lines)",
    titlePrefix: "SolGuard Local GPU AI Triage",
    panelTitlePrefix: "SolGuard Local GPU Triage",
    actionLabel: "Local GPU AI Triage",
    confirmButton: "Send to Local GPU",
    valid: true,
  };
}

function hasAuditorModules(dir: string): boolean {
  return (
    fs.existsSync(path.join(dir, "auditor.py")) &&
    fs.existsSync(path.join(dir, "patch_suggester.py")) &&
    fs.existsSync(path.join(dir, "rust_engine_bridge.py")) &&
    fs.existsSync(path.join(dir, "rust_ast.py"))
  );
}

function expandHome(rawPath: string, homeDir: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed) return "";
  if (trimmed === "~") return homeDir;
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return path.join(homeDir, trimmed.slice(2));
  }
  return trimmed;
}

function isExecutableFile(candidate: string): boolean {
  if (!candidate) return false;
  try {
    if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) {
      return false;
    }
    if (process.platform !== "win32") {
      fs.accessSync(candidate, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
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

export function resolveRustEngineBin(
  configuredBin: string = "",
  solguardDir: string = "",
  extensionPath: string = "",
  workspaceRoot?: string,
  envOverride?: Record<string, string | undefined>
): string | undefined {
  const env = envOverride || process.env;
  const homeDir = (env.HOME || env.USERPROFILE || os.homedir() || "").trim();
  const binNames = process.platform === "win32" ? ["solguard-ast.exe", "solguard-ast"] : ["solguard-ast"];
  const candidates: string[] = [];

  const pushFile = (p: string | undefined) => {
    if (!p) return;
    const expanded = expandHome(p, homeDir);
    if (expanded && !candidates.includes(expanded)) {
      candidates.push(expanded);
    }
  };

  const pushInDir = (dir: string | undefined) => {
    if (!dir) return;
    const expandedDir = expandHome(dir, homeDir);
    if (!expandedDir) return;
    for (const name of binNames) {
      pushFile(path.join(expandedDir, name));
    }
  };

  // 1. Explicit setting and environment override
  pushFile(configuredBin);
  pushFile(env.SOLGUARD_AST_BIN);

  // 2. Extension-local bin/ or active SolGuard checkout release build
  if (extensionPath) {
    pushInDir(path.join(extensionPath, "bin"));
  }
  if (solguardDir) {
    pushInDir(path.join(solguardDir, "rust_engine", "target", "release"));
  }

  // 3. Open workspace builds (works even with bundled Python and empty solguard.cliDir)
  if (workspaceRoot) {
    pushInDir(path.join(workspaceRoot, "rust_engine", "target", "release"));
    pushInDir(path.join(workspaceRoot, "target", "release"));
    pushInDir(path.join(workspaceRoot, "solguard-studio", "rust_engine", "target", "release"));
  }

  // 4. Process PATH entries
  for (const entry of (env.PATH || "").split(path.delimiter)) {
    pushInDir(entry);
  }

  // 5. Standard user/system Rust install dirs (GUI VS Code often omits ~/.cargo/bin from PATH)
  if (env.CARGO_HOME) {
    pushInDir(path.join(env.CARGO_HOME, "bin"));
  }
  if (homeDir) {
    pushInDir(path.join(homeDir, ".cargo", "bin"));
    pushInDir(path.join(homeDir, ".local", "bin"));
  }
  pushInDir("/usr/local/bin");
  pushInDir("/opt/evo-arsenal/bin");

  // 6. Debug builds as final fallback
  if (solguardDir) {
    pushInDir(path.join(solguardDir, "rust_engine", "target", "debug"));
  }
  if (workspaceRoot) {
    pushInDir(path.join(workspaceRoot, "rust_engine", "target", "debug"));
  }

  for (const cand of candidates) {
    if (isExecutableFile(cand)) {
      return cand;
    }
  }
  return undefined;
}

export interface WorkspaceScanOptions {
  sourceOverrides?: Record<string, string>;
  snapshotFiles?: string[];
}

export function runSolGuardScan(
  targetPath: string,
  pythonPath: string,
  solguardDir: string,
  engine: string = "auto",
  sourceOverride?: string,
  rustBinPath?: string,
  workspaceOptions?: WorkspaceScanOptions
): Promise<SolGuardReport> {
  return new Promise((resolve, reject) => {
    const useStdin = typeof sourceOverride === "string";
    const hasWorkspacePayload = Boolean(
      !useStdin &&
        workspaceOptions &&
        ((workspaceOptions.sourceOverrides && Object.keys(workspaceOptions.sourceOverrides).length > 0) ||
          (workspaceOptions.snapshotFiles && workspaceOptions.snapshotFiles.length > 0))
    );
    const stdinMode = useStdin ? "1" : hasWorkspacePayload ? "2" : "0";
    const stdinData = useStdin
      ? sourceOverride
      : hasWorkspacePayload
        ? JSON.stringify({
            overrides: workspaceOptions?.sourceOverrides || {},
            snapshot_files: workspaceOptions?.snapshotFiles || [],
          })
        : undefined;
    const resolvedRustBin =
      engine === "python"
        ? undefined
        : rustBinPath || resolveRustEngineBin("", solguardDir, solguardDir);
    const childEnv: Record<string, string | undefined> = { ...process.env };
    if (resolvedRustBin) {
      childEnv.SOLGUARD_AST_BIN = resolvedRustBin;
    }

    const helperCode = [
      "import json, os, sys",
      "sg_dir, target, eng, stdin_mode = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]",
      "use_stdin = stdin_mode == '1'",
      "sys.path.insert(0, sg_dir)",
      "import auditor as _auditor_mod",
      "import rust_ast as _rust_ast_mod",
      "from auditor import audit_anchor_project",
      "from patch_suggester import suggest_patch",
      "def _fallback_collect(path_arg):",
      "    base = os.path.abspath(path_arg)",
      "    files, warns = {}, []",
      "    rel_of = lambda p: os.path.relpath(p, base).replace(os.sep, '/')",
      "    def _onerr(err):",
      "        warns.append(f'{rel_of(err.filename or base)} — could not read directory.')",
      "    def _read_one(full, name):",
      "        if os.path.islink(full) or not os.path.isfile(full):",
      "            warns.append(f'{name} — skipped symbolic link or non-regular source.')",
      "            return",
      "        try:",
      "            with open(full, encoding='utf-8') as fh:",
      "                files[name] = fh.read()",
      "        except (OSError, UnicodeError):",
      "            warns.append(f'{name} — could not read Rust source as UTF-8.')",
      "    if not os.path.isdir(base):",
      "        _read_one(base, os.path.basename(base))",
      "        return files, warns",
      "    skip = {'target', '.git', 'node_modules', '.anchor', '.venv', '__pycache__', 'dist', 'build'}",
      "    for cur, dirs, names in os.walk(base, onerror=_onerr):",
      "        dirs[:] = sorted(d for d in dirs if d not in skip)",
      "        for d in dirs:",
      "            full = os.path.join(cur, d)",
      "            if os.path.islink(full):",
      "                warns.append(f'{rel_of(full)} — skipped directory symlink.')",
      "        for fn in sorted(names):",
      "            if fn.endswith('.rs'):",
      "                full = os.path.join(cur, fn)",
      "                _read_one(full, rel_of(full))",
      "    return files, warns",
      "def _fallback_apply_review(rep, warns=None):",
      "    if warns:",
      "        rep.setdefault('scope_warnings', []).extend(warns)",
      "    repo_meta = rep.get('repo', {})",
      "    if (not rep.get('files_scanned') or rep.get('parse_warnings') or rep.get('scope_warnings') or rep.get('sol003_suppressed') or repo_meta.get('scope_warnings') or repo_meta.get('truncated')):",
      "        rep.update(grade='REVIEW', security_score=None)",
      "collect_project_sources = getattr(_rust_ast_mod, 'collect_project_sources', _fallback_collect)",
      "apply_review_status = getattr(_auditor_mod, 'apply_review_status', _fallback_apply_review)",
      "warnings = []",
      "src_override = sys.stdin.read() if use_stdin else None",
      "ws_overrides = {}",
      "ws_snapshot_files = set()",
      "def _norm_rel(rk):",
      "    norm_k = rk.replace('\\\\', '/')",
      "    while norm_k.startswith('./'):",
      "        norm_k = norm_k[2:]",
      "    return norm_k.lstrip('/')",
      "if stdin_mode == '2':",
      "    payload = json.loads(sys.stdin.read() or '{}')",
      "    for rk, rv in (payload.get('overrides') or {}).items():",
      "        if isinstance(rk, str) and isinstance(rv, str):",
      "            norm_k = _norm_rel(rk)",
      "            if norm_k:",
      "                ws_overrides[norm_k] = rv",
      "    for rk in (payload.get('snapshot_files') or []):",
      "        if isinstance(rk, str):",
      "            norm_k = _norm_rel(rk)",
      "            if norm_k:",
      "                ws_snapshot_files.add(norm_k)",
      "rel_name = os.path.basename(target) or 'lib.rs'",
      "abs_target = os.path.abspath(target)",
      "if use_stdin:",
      "    snapshots = {rel_name: src_override}",
      "    parent_dir = os.path.dirname(abs_target)",
      "    source_root = parent_dir if os.path.isdir(parent_dir) else None",
      "else:",
      "    if not os.path.exists(abs_target) and not os.path.islink(abs_target):",
      "        raise FileNotFoundError(f'Path not found: {target}')",
      "    snapshots, warnings = collect_project_sources(abs_target)",
      "    for rk in sorted(ws_overrides):",
      "        snapshots[rk] = ws_overrides[rk]",
      "    source_root = os.path.dirname(abs_target) if (os.path.isfile(abs_target) or os.path.islink(abs_target)) else abs_target",
      "report = None",
      "if eng in ('rust', 'rust-syn', 'auto'):",
      "    try:",
      "        from rust_engine_bridge import audit_with_rust_engine, find_rust_engine_bin",
      "        bin_path = find_rust_engine_bin()",
      "        if bin_path:",
      "            try:",
      "                report = audit_with_rust_engine(snapshots, fmt='json', source_root=source_root)",
      "            except TypeError:",
      "                report = audit_with_rust_engine(snapshots, fmt='json')",
      "            report.setdefault('engine', 'solguard-ast-rust-syn-2.0')",
      "            report['rust_bin'] = bin_path",
      "        elif eng in ('rust', 'rust-syn'):",
      "            raise RuntimeError('Compiled solguard-ast binary not found. Install onto PATH or ~/.cargo/bin (cargo install --git https://github.com/nhatdanhho9-wq/solguard-studio solguard-ast), set solguard.rustBin, or switch solguard.engine to auto/python.')",
      "    except Exception:",
      "        if eng in ('rust', 'rust-syn'):",
      "            raise",
      "if report is None:",
      "    try:",
      "        report = audit_anchor_project(snapshots, source_root=source_root)",
      "    except TypeError:",
      "        report = audit_anchor_project(snapshots)",
      "    report.setdefault('engine', 'python-stdlib')",
      "report.setdefault('total_findings', len(report.get('findings', [])))",
      "apply_review_status(report, warnings)",
      "file_sources = {}",
      "for f in report.get('findings', []):",
      "    rel = str(f.get('file') or report.get('filename') or rel_name)",
      "    src_text = snapshots.get(rel)",
      "    if src_text is None:",
      "        src_text = snapshots.get(os.path.basename(rel), '')",
      "    file_sources[rel] = src_text",
      "    f['patch'] = suggest_patch(src_text, f)",
      "for w in list(report.get('parse_warnings') or []) + list(report.get('scope_warnings') or []):",
      "    head = str(w).split(':', 1)[0].split(' — ', 1)[0].strip()",
      "    if head in snapshots and head not in file_sources:",
      "        file_sources[head] = snapshots[head]",
      "for rk in sorted(set(ws_overrides.keys()) | ws_snapshot_files):",
      "    if rk in snapshots and rk not in file_sources:",
      "        file_sources[rk] = snapshots[rk]",
      "if use_stdin or os.path.isfile(abs_target):",
      "    file_sources.update(snapshots)",
      "report['file_sources'] = file_sources",
      "print(json.dumps(report, ensure_ascii=False))",
    ].join("\n");

    const child = cp.execFile(
      pythonPath,
      ["-c", helperCode, solguardDir, targetPath, engine, stdinMode],
      { maxBuffer: 16 * 1024 * 1024, timeout: 30000, env: childEnv },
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
    if (typeof stdinData === "string" && child.stdin) {
      child.stdin.end(stdinData);
    }
  });
}

export function requestGpuTriage(
  baseUrl: string,
  finding: SolGuardFinding,
  sourceContext: string,
  fullSource?: string
): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const info = describeGpuTriageTarget(baseUrl);
    if (!info.valid) {
      reject(new Error(`Invalid GPU triage URL: ${baseUrl}`));
      return;
    }

    let target: URL;
    try {
      target = new URL(info.requestUrl);
    } catch {
      reject(new Error(`Invalid GPU triage URL: ${baseUrl}`));
      return;
    }

    const findingPayload = {
      rule_id: finding.rule_id,
      severity: finding.severity,
      title: finding.title,
      file: finding.file,
      line: finding.line,
      snippet: finding.snippet,
      root_cause: finding.root_cause,
      fix: finding.fix,
    };

    const body = info.isStudioProxy
      ? JSON.stringify({
          finding: findingPayload,
          source: fullSource || sourceContext,
        })
      : JSON.stringify({
          ...findingPayload,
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
          "Accept": "application/json",
          "User-Agent": "Mozilla/5.0 SolGuard-VSCode/2.0.0",
          "Content-Length": Buffer.byteLength(body),
        },
        timeout: 45000,
      },
      (res) => {
        let chunks = "";
        res.on("data", (d) => (chunks += String(d)));
        res.on("end", () => {
          const status = res.statusCode || 0;
          let parsed: Record<string, unknown> | null = null;
          try {
            const rawObj = JSON.parse(chunks);
            if (rawObj && typeof rawObj === "object" && !Array.isArray(rawObj)) {
              parsed = rawObj as Record<string, unknown>;
            }
          } catch {
            parsed = null;
          }

          if (status < 200 || status >= 300) {
            const detail = parsed && typeof parsed.error === "string"
              ? parsed.error
              : parsed && typeof parsed.detail === "string"
                ? parsed.detail
                : chunks.trim().slice(0, 180);
            reject(new Error(`HTTP ${status}${detail ? `: ${detail}` : ""}`));
            return;
          }

          if (!parsed) {
            reject(new Error(`Invalid JSON from GPU triage (HTTP ${status})`));
            return;
          }

          if (parsed.ok === false) {
            reject(new Error(String(parsed.error || "GPU triage service returned ok=false")));
            return;
          }

          const verdict = typeof parsed.triage_verdict === "string" ? parsed.triage_verdict.trim() : "";
          const model = typeof parsed.model === "string" ? parsed.model.trim() : "";
          const riskSummary = typeof parsed.risk_summary === "string" ? parsed.risk_summary.trim() : "";
          if (!verdict || !model || model === "local-gpu" || !riskSummary) {
            reject(new Error("Incomplete GPU triage response (missing verdict, model, or risk_summary)"));
            return;
          }

          resolve(parsed);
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
