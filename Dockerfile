FROM rust:1.88-slim-bookworm AS engine
WORKDIR /build
COPY rust_engine/Cargo.toml rust_engine/Cargo.lock ./
COPY rust_engine/src/ ./src/
RUN cargo build --locked --release

FROM python:3.11-slim
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 solguard
COPY --from=engine /build/target/release/solguard-ast /usr/local/bin/
COPY auditor.py github_auditor.py gpu_triage.py patch_suggester.py rpc_inspector.py \
     rust_ast.py rust_engine_bridge.py server.py solguard_cli.py vsix_release.py test_solguard.py ./
# The DX tab runs test_solguard.py, which reads the labeled fixtures.
COPY rust_engine/src/init_guard.json ./rust_engine/src/
COPY benchmark/cases/ ./benchmark/cases/
COPY benchmark/results.json ./benchmark/
COPY benchmark/external/external_comparison.json ./benchmark/external/
COPY demo_submission/real_world_audit_results.json demo_submission/DEMO_DAY_DECK.html ./demo_submission/
COPY vscode-extension/solguard-vscode-2.0.0.vsix vscode-extension/package.json ./vscode-extension/
COPY vscode-extension/out/*.js ./vscode-extension/out/
COPY index.html inspector.html ./
# Owner-only source files must also be readable by the non-root runtime.
RUN chmod -R a+rX /app
USER solguard
RUN python3 -B -c "import server, sys; server.get_rust_engine_rules(); server._read_vsix() or sys.exit('Missing or incompatible VSIX')" \
    && python3 -B -m unittest -q test_solguard
EXPOSE 9188
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python3 -c "import json,sys,urllib.request; h=json.load(urllib.request.urlopen('http://127.0.0.1:9188/api/health',timeout=3)); sys.exit(not h['release_ready'])"
CMD ["python3", "-B", "-u", "server.py", "--host", "0.0.0.0", "--port", "9188"]
