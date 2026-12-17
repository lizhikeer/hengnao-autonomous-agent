import json
from runtime import Args


def handler(args: Args) -> dict:
    data = json.loads(args.input.input)
    if not (data.get("case_id") or "").strip():
        raise ValueError("缺少调查编号")
    if "trace_id" in data:
        if not (data["trace_id"] or "").strip():
            raise ValueError("请提供有效 trace_id 或直接省略该字段")
    elif (data["case_id"].strip().upper().startswith("CHAIN-")
          or data.get("run_mode") not in (None, "evaluation")
          or not all((data.get(k) or "").strip() for k in ("src_ip", "asset_id", "time_start", "time_end"))):
        raise ValueError("自由调查仅接受独立编号、来源 IP、资产和绝对时间窗，限只读")
    return {"result_key": data}
