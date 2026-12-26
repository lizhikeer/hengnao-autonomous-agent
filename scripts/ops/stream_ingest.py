"""Filebeat 多源事件经 Flink 归一化，单个 Kafka 消费者核对 ClickHouse 回执后提交偏移。"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from scripts import ingest_clickhouse as ch
from scripts.log_cleaners import normalize_logs as logs
from src.web_signals import access_key, summarize, upload_key

BROKER = "kafka:9092"
SOURCES = {
    "access.log": "nginx_access", "auth.log": "auth_log", "conn.log": "zeek_conn",
    "http.log": "zeek_http", "dns.log": "zeek_dns",
    "error.log": "nginx_error",
}


def _ip(value):
    if not value:
        return None
    ip = ipaddress.ip_address(value)
    if not ip.is_global:
        return str(ip)
    return str(ipaddress.ip_network((ip, 24 if ip.version == 4 else 64), strict=False).network_address)


@lru_cache(maxsize=1)
def asset_registry():
    import yaml

    path = Path(__file__).resolve().parents[2] / "config/assets.yaml"
    assets = yaml.safe_load(path.read_text(encoding="utf-8"))["assets"]
    return {entry["asset_id"]: entry["ip"] for entry in assets if entry.get("ip")}


def _web_summary(message, row, file=None):
    if message.lstrip().startswith("{"):
        doc = json.loads(message)
        # 仅识别受控靶机挂载点的固定枚举和编号，普通站点请求提供的同名字段不可充当执行回执。
        if file == "/lab/access.log" and doc.get("asset_id"):
            if doc["asset_id"] != row["asset_id"]:
                raise ValueError("靶机与采集资产不一致")
            if doc.get("guard_id"):
                rule = doc.get("guard_rule")
                if (row.get("status_code") != 403 or doc.get("action_id")
                        or rule not in {"query", "script", "path", "upload", "format", "size"}
                        or not re.fullmatch(r"GUARD-[0-9a-f]{18}", str(doc["guard_id"]))):
                    raise ValueError("请求拒绝回执无效")
                return f"guard={rule};id={doc['guard_id']}"
            if doc.get("action_id"):
                if row.get("status_code") not in {403, 429} or not re.fullmatch(
                    r"ACT-[0-9]{14}-[0-9a-f]{16}", str(doc["action_id"])
                ):
                    raise ValueError("处置回执无效")
                return f"action_id={doc['action_id']}"
        request = doc.get("request", "")
        parts = str(request).split(" ")
        uri = parts[1] if len(parts) >= 2 else str(doc.get("request_uri") or doc.get("uri") or "")
    else:
        parts = message.split('"', 2)[1].split(" ")
        uri = parts[1] if len(parts) >= 2 else ""
    body = row.get("payload_summary") if row["log_source"] == "nginx_access" else None
    summary = summarize(row["asset_id"], row["uri_or_target"] or "", uri.partition("?")[2], body or "")
    if row["log_source"] == "zeek_http" and re.fullmatch(r"request_body_len=\d{1,20}", row["payload_summary"] or ""):
        if not summary:
            return row["payload_summary"]
        fields = json.loads(summary)
        fields["web_v1"]["request_body_len"] = int(row["payload_summary"].partition("=")[2])
        return json.dumps(fields, ensure_ascii=False, separators=(",", ":"))
    return summary


@lru_cache(maxsize=1)
def _upload_config(path, since):
    key = Path(path).read_bytes()
    start = datetime.fromisoformat(since)
    if len(key) != 32 or not start.tzinfo:
        raise ValueError("上传来源校验需要 32 字节独立密钥和带时区的启用时间")
    return key, start


def _bind_upload_origin(row, source):
    """仅为脱敏公网的同名文件核对原始来源。不同文件无法通过此摘要关联访客。"""
    key_path = os.getenv("SECLOG_UPLOAD_KEY")
    if not key_path or not source or row["log_source"] not in {"nginx_access", "zeek_http"}:
        return
    origin = ipaddress.ip_address(source)
    if not origin.is_global or not 200 <= (row.get("status_code") or 0) < 300:
        return
    submitted, accessed = upload_key(row), access_key(row)
    if not (submitted or accessed) or (submitted and accessed and submitted != accessed):
        return
    # 启用之前的事件重投时保持旧字段不变，避免同一编号在 ClickHouse 出现两份内容。
    key, start = _upload_config(key_path, os.environ["SECLOG_UPLOAD_SINCE"])
    if datetime.fromisoformat(row["timestamp"]) < start:
        return
    message = json.dumps(["upload-origin-v1", row["asset_id"], submitted or accessed, str(origin)]).encode()
    tag = hmac.digest(key, message, "sha256").hex()[:32]
    payload = row.get("payload_summary") or ""
    if row["log_source"] == "zeek_http" and re.fullmatch(r"request_body_len=\d{1,20}", payload):
        # Zeek 单独记录正文长度时也要保留来源关联，不能因为多一份旁证而丢失原始方向字节数。
        data = {"web_v1": {"request_body_len": int(payload.partition("=")[2])}}
    elif payload and not payload.startswith('{"web_v1":'):
        return
    else:
        data = json.loads(payload) if payload else {"web_v1": {}}
    data["web_v1"]["上传来源摘要"] = tag
    row["payload_summary"] = json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def parse_event(event):
    file = event["log"]["file"]["path"]
    offset = int(event["log"]["offset"])
    asset = event["fields"]["asset_id"]
    host = str(ipaddress.ip_address(event["fields"]["asset_ip"]))
    if offset < 0 or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", asset):
        raise ValueError("资产或文件位置无效")
    if asset_registry().get(asset) != host:
        asset = "unknown"
    message = event["message"]
    if not isinstance(message, str):
        raise TypeError("日志内容格式错误")
    if file == "/logs/object-audit.log":
        from scripts.ops.object_audit import decode_access

        if asset == "unknown" or event["fields"].get("object_audit") is not True:
            raise ValueError("对象审计缺少有效的采集资产")
        key, fields = decode_access(Path(os.environ["SECLOG_OBJECT_KEY"]).read_bytes(), message, asset)
        row = logs.new_record(**fields, dest_ip=host)
        if logs.validate_record(row):
            raise ValueError("对象审计字段无效")
        return {"key": key, "row": row}
    source = SOURCES[Path(file).name]
    kwargs = {"dest_ip": host}
    if source == "auth_log":
        kwargs["year"] = datetime.fromisoformat(event["@timestamp"]).year
    if source == "nginx_error":
        kwargs["offset"] = event["fields"].get("error_offset", "+00:00")
    row = logs.PARSERS[source](message, "", asset, **kwargs)
    # 会话结束类认证日志可能没有源地址，仍须保留为关联事实，不单独用作处置目标。
    if not row or not row["action_or_method"] or (not row["src_ip"] and source not in {"auth_log", "nginx_error"}):
        raise ValueError("解析失败")
    if source.startswith("zeek") and host not in (row["src_ip"], row["dest_ip"]):
        raise ValueError("网络事件与采集资产无关")
    # 同一文件位置重投沿用事件标识；同秒的重复访问由字节偏移区分。
    identity = json.dumps([asset, host, file, offset, message], ensure_ascii=False).encode()
    key = hashlib.sha256(identity).hexdigest()
    original_source = row["src_ip"]
    row.update(src_ip=_ip(row["src_ip"]), dest_ip=_ip(row["dest_ip"]), trace_id="STREAM-" + key[:24])
    if row["session_id"]:
        row["session_id"] = hashlib.sha256(row["session_id"].encode()).hexdigest()[:24]
    # 仅保留请求路径及工具特征，不转发查询参数、请求正文、凭据或完整 User-Agent。
    if source in {"nginx_access", "zeek_http"}:
        row["uri_or_target"] = (row["uri_or_target"] or "").split("?", 1)[0]
        row["payload_summary"] = _web_summary(message, row, file)
        _bind_upload_origin(row, original_source)
        agent = re.search(r"(?i)nikto|dirsearch|sqlmap|nuclei|nmap|nessus", row["user_agent"] or "")
        row["user_agent"] = agent.group().lower() if agent else None
    elif source in {"zeek_conn", "zeek_dns"}:
        row["uri_or_target"] = f"{row['dest_ip']}:{row['dest_port']}"
    elif source == "auth_log":
        row["payload_summary"] = None
        row["uri_or_target"] = (row["uri_or_target"] or "").split("?", 1)[0]
    row["attack_stage_hint"] = row["attack_stage_hint"] or "unknown"
    if logs.validate_record(row):
        raise ValueError("日志字段无效")
    parsed = {"key": key, "row": row}
    if source.startswith("zeek") and Path(file).parent.parent.name == "pcap":
        digest = Path(file).parent.name
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("原始抓包引用格式错误")
        parsed["capture_id"] = digest
    return parsed


def parse_message(raw):
    try:
        event = json.loads(raw)
        line = event.get("message") if isinstance(event, dict) else None
        if (
            isinstance(line, str) and Path(event["log"]["file"]["path"]).name == "auth.log"
            and re.search(r"\bsshd\[\d+\]: (?:sshd_pam_ipblocker\(sshd:session\)|"
                          r"pam_env\(sshd:session\): deprecated |TRIMEVENT:.*?Sshd(?:LoginSucc|Logonout))", line)
        ):
            result = {"ignored": "auth_session_auxiliary", "key": hashlib.sha256(raw.encode()).hexdigest()}
        else:
            result = parse_event(event)
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError, OSError):
        # 失败记录只携带摘要，避免敏感原文进入异常日志或重试队列。
        result = {"error": "invalid_record", "key": hashlib.sha256(raw.encode()).hexdigest()}
    return json.dumps(result, ensure_ascii=False)


def store_event(event, query):
    """单写入端。编号冲突尝试下一编号，遇到内容变化、重复记录或回读失败停止提交。"""
    key, row = event["key"], event["row"]
    if (
        not re.fullmatch("[0-9a-f]{64}", key) or row["trace_id"] != "STREAM-" + key[:24]
        or set(row) != set(logs.FIELD_ORDER) or logs.validate_record(row)
    ):
        raise ValueError("消息格式异常")
    day = datetime.fromisoformat(row["timestamp"]).strftime("%Y%m%d")
    marker = "stream/" + key
    if "capture_id" in event:
        if not row["log_source"].startswith("zeek") or not re.fullmatch(r"[0-9a-f]{64}", event["capture_id"]):
            raise ValueError("不合法的抓包引用")
        marker += "/pcap/" + event["capture_id"]
    columns = ",".join(ch.INSERT_COLUMNS)

    def lookup(where):
        sql = (
            f"SELECT {columns} FROM log_ai.full_chain_logs WHERE {where} LIMIT 2 "
            "SETTINGS output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow"
        )
        return [json.loads(line) for line in query(sql).splitlines()]

    def expected(log_id):
        item, error = ch.validate_row({**row, "log_id": log_id}, 1, marker)
        if error:
            raise ValueError("日志未通过入库校验")
        return item

    existing = lookup(f"trace_id='{row['trace_id']}'")
    if existing:
        log_id = existing[0]["log_id"]
        if existing != [expected(log_id)]:
            raise ValueError("已存证据与重放内容冲突")
        return log_id
    # 预留盲测清单识别的 13xx–20xx 及独立靶机的 8xxx 号段。已写入的记录仍按原编号回读。
    slots = 8199
    start = int(key[:8], 16) % slots
    for i in range(slots):
        number = (start + i) % slots + 1
        if number >= 1300:
            number += 800
        if number >= 8000:
            number += 1000
        log_id = f"LOG-{day}-{number:04}"
        where = f"log_id='{log_id}'"
        if lookup(where):
            continue
        item = expected(log_id)
        query(f"INSERT INTO log_ai.full_chain_logs ({columns}) FORMAT JSONEachRow\n" + json.dumps(item))
        if lookup(where) != [item]:
            raise ValueError("写入后证据不一致")
        return log_id
    raise RuntimeError("当日可用证据编号耗尽")


def flink():
    from pyflink.common import Types
    from pyflink.common.serialization import SimpleStringSchema
    from pyflink.common.watermark_strategy import WatermarkStrategy
    from pyflink.datastream import StreamExecutionEnvironment
    from pyflink.datastream.connectors.base import DeliveryGuarantee
    from pyflink.datastream.connectors.kafka import (
        KafkaOffsetResetStrategy,
        KafkaOffsetsInitializer,
        KafkaRecordSerializationSchema,
        KafkaSink,
        KafkaSource,
    )

    # 启动时先校验配置，避免配置错误被当成单条脏数据而提交消费进度。
    if key_path := os.getenv("SECLOG_UPLOAD_KEY"):
        _upload_config(key_path, os.environ["SECLOG_UPLOAD_SINCE"])
    env = StreamExecutionEnvironment.get_execution_environment()
    env.add_jars("file:///opt/kafka.jar")
    env.set_parallelism(1)
    env.enable_checkpointing(10000)
    source = (
        KafkaSource.builder().set_bootstrap_servers(BROKER).set_topics("raw_logs")
        .set_group_id("seclog-parser")
        .set_starting_offsets(KafkaOffsetsInitializer.committed_offsets(KafkaOffsetResetStrategy.EARLIEST))
        .set_value_only_deserializer(SimpleStringSchema()).build()
    )
    sink = (
        KafkaSink.builder().set_bootstrap_servers(BROKER)
        .set_record_serializer(KafkaRecordSerializationSchema.builder().set_topic("parsed_logs")
                               .set_value_serialization_schema(SimpleStringSchema()).build())
        .set_delivery_guarantee(DeliveryGuarantee.AT_LEAST_ONCE).build()
    )
    stream = env.from_source(source, WatermarkStrategy.no_watermarks(), "raw_logs")
    stream.map(parse_message, output_type=Types.STRING()).sink_to(sink)
    env.execute("seclog_raw_to_parsed")


def consume():
    from kafka import KafkaConsumer

    env = ch.load_env(Path("/app"))
    consumer = KafkaConsumer(
        "parsed_logs", bootstrap_servers=BROKER, group_id="seclog-writer",
        auto_offset_reset="earliest", enable_auto_commit=False, max_poll_records=1,
    )
    for message in consumer:
        event = json.loads(message.value)
        if "ignored" in event:
            print("auxiliary_record", message.partition, message.offset, flush=True)
        elif "error" in event:
            print("invalid_record", message.partition, message.offset, flush=True)
        else:
            log_id = store_event(event, lambda sql: ch.ch_query(env, sql))
            print("verified", log_id, flush=True)
        consumer.commit()


if __name__ == "__main__":
    if os.environ["STREAM_ROLE"] == "parser":
        flink()
    elif os.environ["STREAM_ROLE"] == "writer":
        consume()
    else:
        raise ValueError("未知流处理角色")
