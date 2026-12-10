# Legacy requirement sets (not used by v1.1)

* `v1.0-full-freeze.txt` — the former `requirements/base.txt`, a full `pip freeze`
  of a v1.0 development environment (torch, transformers, chromadb, openai, ...).
  None of these packages are imported by the v1.1 decision engine.
* `gpu.txt` — the former CUDA add-on set.

Use `requirements/core.txt` (engine) or `requirements.txt` (engine + dashboard).
