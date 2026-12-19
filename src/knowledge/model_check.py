"""发布前验证容器实际挂载的 BGE，再用一次离线编码确认模型可用。"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.request import urlopen

from .config import VECTOR_SIZE


class ModelMountError(RuntimeError):
    """只携带可公开的故障类型，避免将宿主机路径和底层异常返回给调用者。"""


def check_model_files(directory: Path) -> None:
    """挂载为空、目录层次错误、文件不可读时，在加载 Torch 前定位问题。"""
    try:
        config = json.loads((directory / "config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ModelMountError("BGE 模型目录缺少可读的 config.json") from exc
    if not isinstance(config, dict) or (
        config.get("model_type"),
        config.get("hidden_size"),
        config.get("num_hidden_layers"),
    ) != ("bert", VECTOR_SIZE, 4):
        raise ModelMountError("BGE config.json 与 bge-small-zh-v1.5 结构不符")
    # 缺少池化配置时 SentenceTransformer 可能自行选择平均池化，导致线上向量与索引不一致。
    for names in (
        ("modules.json",),
        ("1_Pooling/config.json",),
        ("model.safetensors", "pytorch_model.bin"),
        ("tokenizer.json", "vocab.txt"),
    ):
        if not any(
            (directory / name).is_file()
            and os.access(directory / name, os.R_OK)
            and (directory / name).stat().st_size
            for name in names
        ):
            raise ModelMountError(f"BGE 模型目录缺少可读文件 {' 或 '.join(names)}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--health", action="store_true", help="容器定期探活，避免重复加载模型")
    args = parser.parse_args()
    path = os.environ.get("BGE_MODEL_PATH")
    try:
        if not path:
            raise ModelMountError("容器未配置 BGE_MODEL_PATH，请叠加 knowledge.compose.yml")
        check_model_files(Path(path))
        if args.health:
            with urlopen("http://127.0.0.1:8000/health", timeout=3) as response:
                return int(json.load(response).get("status") != "ok")
        from .embedding import BGEEncoder

        vector = BGEEncoder(path).encode_query("登录异常应核对哪些认证记录")
        print(f"BGE 离线编码通过，输出 {len(vector)} 维")
        return 0
    except ModelMountError as exc:
        print(f"{exc}，请核对 BGE_HOST_PATH 和只读挂载", file=sys.stderr)
    except Exception as exc:
        print(f"BGE 探活或编码失败（{type(exc).__name__}）", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
