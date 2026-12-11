# Installation Guide (v1.1)

The v1.1 decision engine is pure Python. It needs **no GPU, no LLM SDK and no
API key**. It runs the same way on Linux, macOS and Windows.

| goal | command |
|---|---|
| engine only (CLI / library) | `pip install -r requirements/core.txt` |
| engine + Streamlit dashboard (default) | `pip install -r requirements.txt` |
| dataset evaluation extras | `pip install -r requirements/evaluation.txt` |
| tests, lint and type checks | `pip install -r requirements/dev.txt` |
| archived v1.0 LLM modules (`legacy/`), optional | `pip install -r requirements/legacy.txt` |

`requirements/linux.txt` and `requirements/windows.txt` are kept for
compatibility; both include `core.txt`. The former full ML freeze (`base.txt`)
and the CUDA set (`gpu.txt`) are archived in `requirements/legacy/`. v1.1 does
not use them.

PostgreSQL is optional and only used for the audit log. Configure `DB_*` in
`.env`, then run `python -m database.migrations.migrate`.
