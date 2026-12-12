"""Build the self-contained node2 for a separate HengNao read-only canvas."""
from pathlib import Path

NODES = Path(__file__).resolve().parents[1] / "design/hengnao_workflows/platform_nodes"


def build():
    original = (NODES / "v3_code_normalize_verify.py").read_text(encoding="utf-8")
    candidate = (NODES / "v3_code_evidence_review.py").read_text(encoding="utf-8")
    # Keep one handler and one HTTPS transport. The platform cannot import
    # sibling files from the repository.
    entry = "    return _normalize_and_verify(args)"
    if original.count(entry) != 1:
        raise ValueError("node2 入口已变更，请核对绑定")
    original = original.replace(entry,
        '    return review_triage(args.input.seed, _normalize_and_verify(args)["result_key"])')
    imports = candidate[candidate.index("from collections import"):candidate.index("BASE_URL =")]
    helpers = candidate[candidate.index("def _time("):candidate.index("def handler(")]
    body = candidate[candidate.index("def review_triage("):]
    return imports + original + "\n\n" + helpers + body


if __name__ == "__main__":
    import sys
    sys.stdout.reconfigure(encoding="utf-8")
    print(build(), end="")
