"""Build the read-only investigation steps shared by evaluation and approval."""
from pathlib import Path

NODES = Path(__file__).resolve().parents[1] / "design/hengnao_workflows/platform_nodes"


def build_prompt():
    prompt = (NODES / "v3_investigation_prompt.txt").read_text(encoding="utf-8")
    review = (NODES / "v3_review_prompt.txt").read_text(encoding="utf-8")
    checklist = (NODES / "v3_output_checklist.txt").read_text(encoding="utf-8")
    marker = "交付契约"
    if prompt.count(marker) != 1:
        raise ValueError("请核对交付契约的位置")
    return prompt.replace(marker, review.strip() + "\n\n" + marker).rstrip() + "\n\n" + checklist.strip()


def build():
    original = (NODES / "v3_code_normalize_verify.py").read_text(encoding="utf-8")
    candidate = (NODES / "v3_code_evidence_review.py").read_text(encoding="utf-8")
    # Keep one handler and one HTTPS transport. The platform cannot import
    # sibling files from the repository.
    entry = "    return _normalize_and_verify(args)"
    if original.count(entry) != 1:
        raise ValueError("node2 入口已变更，请核对绑定")
    original = original.replace(entry, "    return _review_model(args)")
    adapter = (NODES / "v3_output_format.py").read_text(encoding="utf-8")
    imports = candidate[candidate.index("from collections import"):candidate.index("BASE_URL =")]
    helpers = candidate[candidate.index("def _time("):candidate.index("def handler(")]
    body = candidate[candidate.index("def review_triage("):]
    return imports + original + "\n\n" + helpers + body + "\n\n" + adapter


if __name__ == "__main__":
    import sys
    sys.stdout.reconfigure(encoding="utf-8")
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prompt", action="store_true", help="输出自规划节点的完整提示词")
    print(build_prompt() if parser.parse_args().prompt else build(), end="")
