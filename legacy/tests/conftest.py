"""Archived v1.0 test suite. Run with: python -m pytest legacy/tests"""

import importlib.util

collect_ignore = []
if importlib.util.find_spec("groq") is None:  # optional: pip install -r requirements/legacy.txt
    collect_ignore.append("llm/test_groq_provider.py")
