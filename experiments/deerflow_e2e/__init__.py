"""DeerFlow E2E harness-side pieces (trusted): sidecar server process,
principal setup runner, config templates and the in-runtime driver.

The driver runs inside the DeerFlow backend venv (downloaded, sha256-pinned
snapshot) and therefore executes third-party code; that step requires
explicit user authorization. Everything in serve_sidecar.py / setup_runner.py
runs ONLY first-party code from the project's Python environment.
"""
