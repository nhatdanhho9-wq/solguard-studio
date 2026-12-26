FROM python:3.11-slim
WORKDIR /app
RUN useradd -r -u 10001 solguard
COPY auditor.py rust_ast.py rpc_inspector.py server.py index.html solguard_cli.py ./
RUN chown -R solguard:solguard /app
USER solguard
EXPOSE 9188
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9188/api/health', timeout=3)" || exit 1
CMD ["python3", "-u", "server.py", "9188"]
