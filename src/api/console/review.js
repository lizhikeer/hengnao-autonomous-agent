// 只在本页内存保留审批凭据。展示文本统一使用 textContent，日志内容不能变成页面脚本。
"use strict";
const $ = id => document.getElementById(id);
const dialog = document.querySelector("dialog");
const verificationLabels = {
  wrong_case:"案件编号不符",wrong_asset:"目标资产不符",missing_anchor:"缺少初始来源证据",
  unregistered_citations:"引用本案未登记的日志",duplicate_citations:"证据编号重复",
  invalid_citations:"证据编号格式错误",no_citations:"缺少证据编号",approval_required:"未按要求标记人工审批",
  extra_field:"包含额外字段",invalid_output:"结果不符合约定格式",invalid_attack_type:"攻击分类或阶段组合无效"
};
function rejectionLabel(code) {
  if (Object.hasOwn(verificationLabels,code)) return verificationLabels[code];
  const messages = {missing:"缺少字段",type:"字段类型错误",enum:"字段取值不在允许范围",invalid:"字段无效"};
  const match = /^(missing|type|enum|invalid)_(.+)$/.exec(code);
  return match ? messages[match[1]]+" "+match[2] : "结果未通过校验";
}
function rejectedResults(timing) {
  return Object.entries(timing?.rejections || {}).map(
    ([reason,count])=>rejectionLabel(reason)+" "+count+" 次").join(" · ");
}
function reviewTiming(timing) {
  if(!timing?.calls)return "";
  const details=[timing.calls+" 次，工具耗时 "+timing.active_seconds+" 秒"];
  if(timing.failed)details.push("失败 "+timing.failed+" 次");
  if(timing.measured)details.push("未新增编号的非空查询 "+timing.repeated+" 次");
  if(timing.empty)details.push("空结果 "+timing.empty+" 次");
  return details.join(" · ");
}
const tabs = {patrol:"巡检调查",pending:"待审批",active:"生效中",revoked:"已解除",history:"审批记录",notifications:"通知记录",stream:"实时调查",backlog:"案例待审"};
const labels = {
  ssh_sample_changed:"SSH 记录已变化，原样本未发送",
  invalid_source:"日志类型无效",invalid_limit:"返回条数或格式错误",invalid_capture:"抓包编号格式错误",
  invalid_query_text:"知识检索文本无效",invalid_input:"工具参数格式错误",unregistered_case:"调查编号未登记",
  missing_case:"缺少调查编号",
  capture_missing:"日志无法关联抓包",capture_endpoint:"抓包通信端点不一致",missing_filter:"缺少查询条件",
  mixed_windows:"时间窗冲突",missing_start:"缺少起始时间",invalid_timestamp:"时间格式无效",window_order:"起止时间颠倒",
  relative_window:"相对时间窗无效",outside_case:"超出调查时段",source_config:"数据源配置有误",
  backend_params:"查询参数无效",login_evidence:"缺少登录证据",login_subject:"账号或资产不符",
  login_history:"登录历史无法核验",login_scope:"登录记录超出范围",missing_subject:"缺少账号或资产",
  login_unregistered:"登录编号未在本案登记",login_other_source:"登录记录属于其他来源",
  login_non_auth:"补查编号来自非认证日志",login_non_event:"认证记录未标记登录成功或失败",
  login_missing_identity:"登录记录缺少账号或资产",
  HIGH:"高风险",MEDIUM:"中风险",CRITICAL:"严重风险",LOW:"低风险",
  rate_limit:"限速",block_ip_short_term:"短时封禁",block_ip:"长效封禁",isolate_account:"账号隔离",
  insufficient_evidence:"证据不足",Scan:"扫描探测",none:"无需处置",investigating:"调查中",
  needs_review:"待复核",verified:"已核验",PENDING_APPROVAL:"待审批",APPROVED:"已批准",
  REJECTED:"已拒批",EXECUTED:"生效中",REVOKED:"已解除",expired:"到期自动解除",SYSTEM_TIMEOUT:"系统",
  queued:"待投递",sending:"投递中",sent:"已投递",failed:"投递失败",cancelled:"已取消",
  no_action:"未申请动作",approval_required:"等待审批",executed:"已登记执行",revoked:"已解除",blocked_by_policy:"策略拒绝",
  stale:"已超出处置时间窗",masked_source:"仅有脱敏网段",outside_scope:"资产未授权",requires_review:"需人工核对",
  shared_source:"共享入口，仅供调查",control_source:"对照访客，仅供核验",
  profile_only:"仅有画像偏离，待核查",new_source_ip:"新来源",outside_active_hours:"非常用时段",
  manual_only:"仅供复核",ready:"排队中",running:"恒脑调查中",cooldown:"等待重新提交",
  receiving_late:"首查超时，仍在接收原回执",late_expired:"接收期限内未收到完整回执",
  merged:"已合并到后续调查",
  duplicate_pending_block:"同一证据的封禁申请正在审批",
  duplicate_active_block:"同一证据的封禁已生效，未延长",
  missing_block_basis:"缺少本案目标的触发证据",
  no_block_trigger:"封禁建议缺少支持末段攻击的同源触发记录",
  late_source_mismatch:"迟到回执的来源与本案不符",
  prechecking:"排队期间核验先行限速条件",
  effect_missing_pair:"同一接口缺少限速期间或解除后的目标与对照重访",
  target_unblocked:"目标在限制期间仍收到未拦截的响应",
  control_denied:"未受控访客收到 403 或 429，需排查误拦",
  control_server_error:"其他访客收到服务器错误，需排查业务影响",
  unmatched_rejection:"目标响应与处置单或预期状态不符",
  other_asset:"该资产未接入当前靶机的处置核验",
  missing_target_receipt:"缺少本单对目标的拦截记录",
  missing_control_receipt:"缺少同一接口正常访客的 200 对照记录",
  effect_order_mismatch:"拒绝响应缺少本次处置单号或属于其他处置",
  effect_scope_mismatch:"处置单与目标、资产或时间不一致",effect_query_incomplete:"回读记录不完整或有重复",
  effect_missing_original:"未找全原始触发记录",
  case_mismatch:"回执编号与调查不符",asset_mismatch:"回执资产与调查不符",
  empty_platform_result:"恒脑未返回可核实的调查对象和引用",
  incomplete_scan_authorization:"扫描授权或引用未完整核实，需人工复核",
  no_attack_basis:"没有可支持处置的攻击结论",
  contradictory_diagnosis:"恒脑标为非恶意却给出了攻击类型，等待复核",
  unsupported_rate_category:"自动限速仅支持单一的扫描探测或口令攻击",
  rate_needs_review:"限速建议要求人工复核，本次未自动执行",
  config_permission_unknown:"管理配置写请求缺少操作授权依据",
  duplicate_snapshot:"调查日志编号重复",invalid_verdict:"回执格式或判定无效",
  outside_snapshot:"引用超出本案记录",missing_trigger:"缺少本案触发记录的引用",
  incomplete_ssh_pair:"SSH 引用缺少相互匹配的认证和连接记录",
  patrol_source_mismatch:"回执来源与抽查来源不一致",
  recheck_source_mismatch:"补查回执中的地址与本案来源或已限定的通信对端不符",
  patrol_clear:"抽查未见异常",
  baseline:"原版",timeline:"时间线核查版",bounded:"限定补查版",corroborated:"分阶段核验版",policy:"资产授权版",
  unconfirmed_scan:"引用记录不足以确认多路径探测",unconfirmed_auth_pattern:"认证失败模式缺少佐证",
  icon_read_unverified:"未能确认同一来源在调查时段内仅有一次普通图标读取，需复核",
  network_review_only:"其他采集点的连接支持口令尝试判断，仅供人工复核",
  network_pending:"关联连接与模型结论或引用未对齐，需人工核实",
  Brute_Force_After_Scan:"端口探测后尝试多个账号",
  missing_web_evidence:"未引用目标来源的网站请求",unconfirmed_web_signal:"网站日志缺少对应的攻击特征",
  object_permission_unknown:"同一接口访问多个对象，需核实账号权限与对象归属",
  denied_completed:"授权拒绝但已执行",allowed_completed:"授权允许且已执行",
  audit_pending:"等待授权回执",audit_conflict:"回执冲突，待核实",
  denied_blocked:"授权拒绝并已拦截",audit_uncertain:"授权或执行结果待核实",
  audit_ip_action:"按请求号核查事务，缺少封禁地址的依据",audit_missed:"恒脑漏判或漏引越权操作记录",
  denied_attempts:"针对多个他人对象的越权尝试已拦截",
  audit_mismatch:"审计记录不支持该攻击判断",
  session_object_access:"会话切换来源后访问多个对象，疑似越权",
  object_operation:"批量访问后提交对象",object_followup:"提交后回查关联对象",
  unconfirmed_remote_endpoint:"无法核实外连对端",
  upload_outbound_review:"上传来源与外连对端不同，需核实外连进程与文件执行记录",
  outbound_after_access:"同名文件访问后主机出现异常外连",
  dns_peer_only:"仅能定位 DNS 对端，需核实解析器授权",
  dns_source_only:"只有 DNS 流量，缺少针对该地址的独立处置依据",
  dns_risk_review:"本地核实 DNS 通信异常，数据泄露待查",
  dns_pending:"周期性 DNS 通信待核对来源、解析器和共同引用",
  unexplained_activity:"正常判定仍有异常线索待核实",unverified_chain:"部分阶段或先后顺序缺少证据",
  authorized_scan_conflict:"攻击判定与已核实的扫描授权冲突，暂停处置",
  web_client_conflict:"多个网站攻击阶段缺少同一访客、同一服务的关联证据",
  local_alert_review:"本地已核实异常，恒脑未确认，转人工复核",
  distinct_probes:"多路径或多端口探测",login_after_failures:"失败后登录成功，需核实身份",
  protected_path_probe:"异常请求前出现多路径访问和敏感文件探测",
  denied_path_revisited:"多个敏感路径访问失败，随后回访其中一个路径",
  followup_login:"端口探测后同一服务出现多账号认证失败",activity:"常规线索",
  target_type_not_allowed:"该资产类型无此处置权限",asset_type_mismatch:"资产角色与台账不符",
  protected_asset:"目标是受保护资产本身",policy_unavailable:"授权策略不可用",
  missing_approval:"建议未要求必要的人工审批",allowlist_ip:"该来源受白名单保护",
  allowlist_asset:"该资产受白名单保护",allowlist_user:"该账号受白名单保护",
  failed_logins:"集中认证失败",same_file_accessed:"上传后访问同名文件，执行结果未知",
  upload_identity_conflict:"同名文件的提交与访问在账号、会话或目标上存在冲突",
  upload_identity_unknown:"同名文件的提交与访问无法归属同一主体",
  response_only:"请求收到成功响应，影响待查",attempt_only:"仅有请求尝试",periodic_dns:"周期性 TXT 查询及连接",
  outbound_pattern:"多项外连特征同时出现",
  server_errors_only:"相关请求被拒或服务异常，待补证",
  effective:"处置有效",EFFECT_OK:"已恢复",EFFECT_ADJUST:"建议调整",EFFECT_UNKNOWN:"证据不足",
  window_elapsed:"线索已超出查询窗口",TimeoutError:"请求超时",http_error:"平台接口异常",
  ResponseTooLarge:"平台回执超长，未采用截断结果",URLError:"平台连接失败",
  evidence_scope:"引用与本案范围不符",workflow_code:"工作流代码执行失败",remote_timeout:"恒脑服务超时",
  ambiguous_output:"未解析出唯一完整的调查结果",empty_citations:"调查结果未提供可引用的日志编号",
  platform_internal:"恒脑返回内部服务调用失败",
  provider_balance:"DeepSeek 返回余额不足，请核对恒脑绑定的模型账户",
  scope_unavailable:"调查范围登记失败",
  query_logs:"日志查询",get_context:"上下文核对",search_knowledge:"知识检索",
  request_blocked:"已拒绝该请求",query:"SQL 语句结构",script:"浏览器脚本特征",path:"文件路径不合规",
  upload:"上传格式不合规",format:"请求格式错误",size:"请求超长",
  unconfigured:"未配置处置凭据",invalid_evidence:"本案证据核验失败",scope_mismatch:"证据范围不符",
  unknown:"待核实",no_direct_evidence:"缺少直接证据",rejected:"申请被拒绝",invalid_target:"目标无效",
  unregistered:"查询登记核验失败",interrupted:"调查进程中断",platform_rejected:"恒脑未返回有效结果",
  Brute_Force:"密码爆破",SQL_Injection:"SQL 注入",XSS:"跨站脚本",Path_Traversal_Privilege:"遍历与越权",
  Malicious_Upload:"恶意上传",C2_Exfiltration:"可疑外连"
};
let credential = "", data, tab = "patrol", current, generation = 0, busy = false;
const label = x => Object.hasOwn(labels,x) ? labels[x] :
  typeof x==="string" && x.includes("_After_") ? x.split("_After_").reverse().map(label).join(" → ") : x;
const diagnosisLabel = x => x==="none" ? "未发现攻击" : label(x);
function confirmedScanReview(review) {
  return review?.status==="verified" && review.verified===true && review.authorized_scan===true
    && review.diagnosis==="none" && !review.error && !review.evidence_gap;
}
function recoverySummary(r) {
  // 原案的本地判断、失败原因和补查结论分别展示。
  if(!r.timeout_review)return "";
  const review=r.timeout_review;
  if(review.status==="running")return "恒脑正在只读补查";
  if(confirmedScanReview(review))return "只读补查 · 已核实授权扫描";
  if(review.status==="verified" && review.verified===true && review.diagnosis)
    return "恒脑只读补查 · "+diagnosisLabel(review.diagnosis);
  if(localReviewFacts(review))return "补查待复核 · 已回读本地记录";
  return "只读补查待核实";
}
function recheckFacts(review) {
  return review?.verified===true ? observationText(review.observations,confirmedScanReview(review)) : "";
}
function localReviewFacts(review) {
  if(review?.verified!==false || review.status!=="manual_only" || review.diagnosis ||
     review.evidence_log_ids?.length || review.readback_error)return "";
  return observationText(review.local_observations,false);
}
function observationText(facts, authorized) {
  if(!Array.isArray(facts?.log_ids) || !facts.log_ids.length)return "";
  if(facts.kind==="login_failures" && Number.isInteger(facts.pairs) && facts.pairs*2===facts.log_ids.length &&
     Number.isInteger(facts.accounts) && facts.accounts>0 && facts.accounts<=facts.pairs)
    return facts.pairs+" 次登录失败与连接记录逐条匹配，涉及 "+facts.accounts+" 个账号。";
  if(facts.kind==="ssh_pair" && facts.log_ids.length===2){
    if(facts.result==="login_success")return "SSH 连接与成功登录记录匹配，登录授权仍需核实。";
    if(facts.result==="login_failure")return "SSH 连接与一次登录失败记录匹配。";
  }
  if(facts.kind==="dns_pattern"){
    const paired=facts.paired ? "按会话和时间配对 "+facts.paired+" 条" : "无直接会话配对";
    return facts.distinct+" 个不同 TXT 长标签，间隔中位数 "+facts.interval+" 秒，同期 "+
      facts.connections+" 条 DNS 连接，"+paired+"。控制通信和数据外传仍需核实。";
  }
  const names={XSS:"跨站脚本",SQL_Injection:"SQL 注入",Path_Traversal_Privilege:"目录遍历",Malicious_Upload:"可疑脚本上传"};
  if(facts.kind==="web_request" && Object.hasOwn(names,facts.category)){
    const context=authorized?"已按完整引用和当前台账核实扫描授权。":Number.isInteger(facts.in_scan_window)
      ?"其中 "+facts.in_scan_window+" 条在登记的扫描时段内，需核对操作授权。"
      :"执行结果仍需核实。";
    return facts.log_ids.length+" 条网站请求含"+names[facts.category]+"特征并返回 2xx。"+context;
  }
  return "";
}
const date = x => x ? new Date(typeof x === "number" ? x*1000 : x).toLocaleString("zh-CN",{hour12:false}) : "";
const check = x => x === true ? "通过" : x === false ? "未通过" : "";
const checkStatus = {busy:"复核繁忙",deadline:"已停止等待",cancelled:"已取消",query_timeout:"查询超时",failed:"查询异常"};
function reviewStatus(r,kind){
  const status=r.review_status?.[kind], extra=r.late_checks?.[kind];
  if(!extra)return checkStatus[status] || "";
  return ["迟到回读"+check(extra.verified),date(extra.finished),label(extra.diagnosis),
    extra.evidence_log_ids?.join("、"),"仅供查阅"].filter(Boolean).join(" · ");
}
const recoveryStates = {
  active:"处置有效期内",waiting:"等待目标与对照访客重访",restored:"目标与对照访客均访问成功",
  denied:"目标仍被拒绝，需复核",impact:"访问异常，需复核",insufficient:"五分钟内缺少对照证据"
};
const observation = item => item ? "HTTP "+item.status+" · "+date(item.at) : "";
function el(tag,text) {
  const node=document.createElement(tag);
  node.textContent=text ?? "";
  return node;
}
function exit() {
  generation++;
  $("casePages")?.remove();
  credential=""; data=null; current=null;
  dialog.close();
  $("review").reset(); $("login").reset(); $("search").value="";
  for(const key of ["records","details","identity","message","updated","error"]) $(key).replaceChildren();
  document.querySelector("nav").replaceChildren();
  $("board").hidden=$("logout").hidden=true; $("login").hidden=false;
}
async function api(url,body) {
  const auth=credential;
  const response=await fetch(url,{method:body?"POST":"GET",cache:"no-store",redirect:"error",
    headers:{Authorization:"Bearer "+auth,"Content-Type":"application/json"},
    body:body ? JSON.stringify(body) : undefined});
  if(auth!==credential) throw Error("会话已结束");
  const json=await response.json();
  if(response.status===401) exit();
  if(!response.ok) throw Error(json.message || (typeof json.detail==="string" && json.detail) || "请核对提交内容与服务状态");
  return json;
}
function description(r) {
  const rechecked=recheckFacts(r.timeout_review);
  const localFacts=localReviewFacts(r.timeout_review);
  const exchange=r.local_alert?.web_exchange;
  const transfer=r.local_alert?.transfer;
  const batch=r.local_alert?.observation==="object_followup" ? r.local_alert : null;
  const session=r.local_alert?.session_access_ids;
  // 旧台账把“恶意但没有攻击类型”记为缺证阶段。展示原判冲突，保留其他阶段的补证提示。
  const missingType=r.model_malicious===true && ["none","insufficient_evidence"].includes(r.model_diagnosis);
  const unsupported=r.stage_review?.unsupported?.filter(kind=>!missingType || kind!==r.model_diagnosis);
  const fields=[
    ["调查编号",r.case_id],["审批单",r.approval_id],["处置单",r.action_id],
    ["调查来源",r.scheduled_patrol?"定时抽查":""],["恒脑引用日志",r.cited_log_ids?.join("、")],
    ["调查提示词",label(r.request_prompt)],
    ["来源或目标",r.source || r.target],["处置动作",label(r.action)],["证据编号",r.evidence_log_ids?.join("、")],
    ["调查结论",r.diagnosis_source==="local"?"本地告警待复核":
      r.diagnosis_source==="authorized_scan"?"授权扫描已核实，未执行处置":
      r.stage_review?.session_access_ids?.length?"脚本提交后会话换源并访问多个对象，疑似越权，待核对授权":
      r.diagnosis_source==="joint_web_review"?"联合复核 · "+label(r.diagnosis):
      r.diagnosis_source==="network_review"?"跨采集点复核 · "+label(r.diagnosis):
      r.local_alert && r.state==="investigating" && r.diagnosis==="unknown"?"等待恒脑回执":label(r.diagnosis)],
    [r.diagnosis_source==="platform_login_review"?"恒脑登录复核结果":"恒脑原判",
      r.model_diagnosis==="none"?"未发现攻击":label(r.model_diagnosis)],
    ["判定冲突",missingType?"恒脑标记为恶意，但未确认攻击类型。请结合已核实的日志复核。":""],
    ["来源冲突",r.stage_review?.local_source_ids?.length?
      "恒脑给出的来源无法与本案日志对应。仅保留本地告警，未提交处置。依据 "+r.stage_review.local_source_ids.join("、"):""],
    ["共同引用的异常请求",r.stage_review?.shared_request_ids?.length?
      r.stage_review.shared_request_ids.join("、")+" · 后续攻击阶段缺少证据，保留请求告警待核实。":""],
    ["批量操作待核实",batch?
      `同一来源读取 ${batch.reads} 个对象，提交 ${batch.operations} 笔操作，随后查询关联对象。请核对账号权限、对象归属和事务结果。`:""],
    ["本地读取、提交与回查",batch?.followups.map(v=>[v.read_id,v.operation_id,v.followup_id].join(" → ")).join("、")],
    ["独立核验的本地告警",r.local_alert && !batch?[
      session?"跨站脚本后会话换源，需核对对象授权":label(r.local_alert.diagnosis),label(r.local_alert.risk),
      session?`提交 ${session[0]}，浏览 ${session[1]}，换源后读取 ${session.slice(2).join("、")}`:r.local_alert.log_ids.join("、")
    ].join(" · "):""],
    ["周期读取",exchange?`${exchange.reads.length} 次 GET，间隔中位数 ${exchange.interval} 秒 · ${exchange.reads.join("、")}`:""],
    ["同期长连接",exchange?exchange.connections.join("、")+" · "+
      (exchange.matched_sessions?`匹配 ${exchange.matched_sessions} 个会话`:"仅按对端和时间关联"):""],
    ["共同引用的外连记录",r.stage_review?.shared_outbound_ids?.join("、")],
    ["仅本地核实的长连接",r.stage_review?.local_outbound_ids?.join("、")],
    ["后续提交",exchange?"POST "+exchange.post+" · 需核对进程、备份授权及实际发送内容，尚未确认数据泄露。":""],
    ["外发量突增",transfer?`小流量连接 ${transfer.connections.join("、")}，间隔中位数 ${transfer.interval} 秒。`+
      `${transfer.transfer} 外发 ${transfer.sent} 字节。需核对备份任务和传输内容。`:""],
    ["补判阶段",r.stage_review?.supplement ? label(r.stage_review.supplement.added)+" · "+r.stage_review.supplement.log_ids.join("、") : ""],
    ["登录提交与认证失败",r.stage_review?.supplement?.login_pairs?.map(
      pair=>pair.request_id+" ↔ "+pair.failure_id).join("、")],
    ["调查排序依据",label(r.lead)],
    ["接续调查编号",r.merged_into],
    ["跨采集点核对",r.network_review?[
      r.network_review.rechecked?"后台已复核":"回读未通过",
      r.network_review.finding?label(r.network_review.finding):"",
      r.network_review.receipt_verified?"登录复核回执已核验，待人工确认":"",
      r.diagnosis_source==="platform_login_review"?"平台已采用配对结论":
        r.network_review.aligned?"与恒脑判断一致":r.network_review.receipt_verified?"复核补充了恒脑原判":"需独立核实",
      Number.isFinite(r.network_review.elapsed_seconds)?"失败记录跨度 "+r.network_review.elapsed_seconds+" 秒":"",
      "端口 "+r.network_review.port,r.network_review.accounts+" 个账号",
      r.network_review.pairs+" 次连接与失败配对","恒脑引用 "+r.network_review.cited_failures+" 条失败记录",
      r.network_review.probed_ports?"此前探测 "+r.network_review.probed_ports+" 个端口":""
    ].filter(Boolean).join(" · "):""],
    ["授权限制",label(r.policy_restriction)],
    ["越权风险",r.audit_risk?label(r.audit_risk)+" · "+(r.audit_risk==="HIGH"?"授权拒绝后仍执行":"连续尝试已被应用拦截"):""],
    ["恒脑原判风险",r.audit_risk && r.model_risk?label(r.model_risk):""],
    ["越权执行记录",r.audit_violation_ids?.join("、")],
    ["逐笔授权核对",r.object_checks?.map(c=>[c.visit_id,label(c.fact),c.audit_id].filter(Boolean).join(" · ")).join("；")],
    ["已拦截的越权尝试",r.audit_attempt_ids?.join("、")],
    ["DNS 独立复核",r.dns_review?[
      r.dns_review.distinct+" 个不同 TXT 标签",r.dns_review.connections+" 条连接",
      "间隔中位数 "+r.dns_review.interval+" 秒",r.dns_review.model_peer_match?"双方对端一致":"恒脑未指向该对端",
      "需核实进程与传输内容"
    ].join(" · "):""],
    ["DNS 共同引用",r.dns_review?.common_ids.join("、")],
    ["DNS 本地告警",r.stage_review?.local_dns?"周期通信异常，外连对端与传输内容待核实。仅供复核。":""],
    ["双方引用的 DNS 记录",r.stage_review?.local_dns?.common_ids.join("、")],
    ["仅本地核实的 DNS 连接",r.stage_review?.local_dns?.local_flow_ids.join("、")],
    ["DNS 会话对应",r.dns_review?.session_pairs?.length===0?"仅同一时段，缺少会话匹配":
      r.dns_review?.session_pairs?.map(pair=>pair.query_id+" ↔ "+pair.flow_id).join("、")],
    ["审计演练",r.audit_exercise?"只读核查，不进入正式记忆库":""],
    ["应用授权与执行",Object.entries(r.stage_review?.object_audits || {}).map(([id,v])=>id+" "+label(v)).join("；")],
    ["分阶段证据",r.stage_review?.stages?.map(s=>[date(s.first),label(s.kind),label(s.observation),s.log_ids.join("、")].join(" · ")).join("；")],
    ["独立核实的阶段",r.stage_review?.supported_primary?.split("_After_").reverse().map(label).join(" → ")],
    ["各阶段共同引用",r.stage_review?.shared_chain_ids?.join("、")],
    ["本地补查的登录失败记录",r.stage_review?.local_login_ids?.join("、")],
    ["待核实的配置写请求",r.stage_review?.pending_config_ids?.join("、")],
    [r.diagnosis_source==="joint_web_review"?"恒脑原判缺证阶段":"待补证阶段",unsupported?.map(label).join("、")],
    ["需单独核查的探测",r.stage_review?.independent_probes?.length?
      "访客或服务未匹配 · "+r.stage_review.independent_probes.join("、"):""],
    ["扫描授权覆盖",r.stage_review?.authorized_scan_ids?.join("、")],
    ["正常结论待核查",r.stage_review?.unresolved_signals?.map(s=>[
      s.channel==="trigger"?"触发记录":"本地复核",s.kind==="object_access"?"批量对象访问":label(s.kind),
      s.log_ids.join("、")
    ].join(" · ")).join("；")],
    ["前置访问与后续请求",r.stage_review?.probe_context?.map(v=>[
      v.probe_ids.length?"多路径访问":"单独线索，未计入扫描阶段",
      v.context_ids.join("、"),v.denied_id ? "同一路径 "+v.denied_id+" → "+v.followup_id : "后续 "+v.followup_id
    ].join(" · ")).join("；")],
    ["文件访问记录",r.stage_review?.upload_steps?.map(v=>[
      v.entry?"读取上传入口 "+v.entry:"","提交 "+v.upload,"访问同名文件 "+v.access,
      v.gap?label(v.gap):"执行结果待查"
    ].filter(Boolean).join(" · ")).join("；")],
    ["重复访问",r.stage_review?.repeated_uploads?.map(v=>
      `提交 ${v.upload} 后 ${v.seconds} 秒内，同一来源访问同一路径 ${v.visits.length} 次。网站日志 ${v.visits.join("、")}`
    ).join("；")],
    ["仅本地核实的同文件回访",r.stage_review?.local_upload_ids?.join("、")],
    ["访问后外连",r.stage_review?.upload_outbound?.map(v=>[
      "提交 "+v.upload,"访问 "+v.access,"目的端口 "+v.port,v.flow_ids.join("、"),
      v.masked?"仅能定位网段，外连归属待查":"需核实发起连接的进程"
    ].join(" · ")).join("；")],
    ["会话来源变化",r.stage_review?.web_followups?.sessions?.map(v=>[
      "脚本提交 "+v.script_id,"用户访问同一页面 "+v.view_id,
      "同一会话从提交来源访问 "+v.reuse_ids.join("、"),"需核实会话归属"
    ].join(" · ")).join("；")],
    ["后续导出或下载",r.stage_review?.web_followups?.exports?.map(v=>[
      "前序请求 "+v.request_id,(v.same_session?"同一账号与会话 ":"同一来源 ")+v.export_id,
      "响应 "+v.bytes_out+" 字节","需核对授权与响应内容"
    ].join(" · ")).join("；")],
    ["批量访问待核实",r.stage_review?.object_access?.map(v=>[
      v.script_id?"此前脚本提交 "+v.script_id:"",
      v.pivot_id?"同一会话此前的来源记录 "+v.pivot_id:"",v.log_ids.length+" 个对象",v.log_ids.join("、"),
      v.operation_ids?.length?"后续提交 "+v.operation_ids.join("、"):""
    ].filter(Boolean).join(" · ")).join("；")],
    ["关联对象回查",r.stage_review?.object_access?.flatMap(v=>(v.followups || []).map(item=>
      "读取 "+item.read_id+" → 提交 "+item.operation_id+" → 回查 "+item.followup_id
    )).join("；")],
    ["额外观察",r.stage_review?.omitted?.filter(v=>v!==r.stage_review.supplement?.added).map(label).join("、")],
    ["时间顺序",r.stage_review?.order_conflict?"证据时间与阶段顺序不符或重叠":""],
    ["恒脑原建议",label(r.dns_policy?.original_action || r.address_policy?.original_action || r.original_recommendation || r.recommendation)],
    ["策略核对后建议",["stale","no_direct_evidence","no_block_trigger"].includes(r.disposition)
      ?"原建议未提交，需核对新的触发证据":r.policy_restriction?label(r.recommendation):""],
    ["时效核对",({before_queue:"入队前已过期",queue:"排队期间过期",before_model:"本次调用前已过期",
      model:"等待恒脑期间过期",verification:"核验期间过期",invalid_time:"证据时间无效",
      future_time:"证据时间晚于核验时间",clock_change:"系统时间发生变化，无法确定过期环节"})[r.expired_at_stage]||""],
    ["证据发生至处置核验",Number.isFinite(r.evidence_age_seconds)?r.evidence_age_seconds+" 秒":""],
    ["地址保护",r.address_policy?label(r.address_policy.reason)+"，不执行地址处置，保留原诊断。":""],
    ["封禁复核",r.shortened==="web_request_only"?"现有证据仅支持网站攻击尝试，按短时封禁申请":""],
    ["处置复核",r.dns_policy?"不执行地址处置，转人工核查。"+label(r.dns_policy.reason):""],
    ["本地核验",check(r.effect) || (r.effect_reason?"待核实":"")],
    ["核验依据",label(r.effect_reason)],
    ["资产",r.asset_id],["查询证据",check(r.registry_verified)],["处置状态",label(r.disposition)],
    ["处置回执",r.receipt_conflict?"回执与原申请不符，需核对原单":r.receipt_recovered?"已按原请求找回":
      r.receipt_lookup?"正在查回原单，未重复提交":""],
    ["同来源涉及资产数",r.related_asset_count],["本案目标地址",r.scope_destination],
    ["关联调查",Object.entries(r.related_cases || {}).sort((a,b)=>a[1].time.localeCompare(b[1].time))
      .map(([id,v])=>[date(v.time),v.asset,({probe:"此前端口探测",login_failure:"后续认证失败",
        upload:"此前上传并访问文件",egress:"随后主机外连"})[v.stage],
        label(v.diagnosis),v.verified_count==null?"引用待核验":v.verified_count+" 条引用已核验",id]
        .filter(Boolean).join(" · ")).join("；")],
    ["关联线索",Object.values(r.related_cases || {}).filter(v=>v.hypothesis==="Brute_Force_After_Scan")
      .map(v=>v.affected_asset+" 端口被探测后，5 分钟内 "+v.accounts+" 个账号认证失败，疑似密码爆破").join("；")],
    ["上传与外连",Object.values(r.related_cases || {}).filter(v=>v.hypothesis==="upload_then_egress")
      .map(v=>"两案共同核实 "+v.verified_count+" 条外连，目的端口 "+v.port+"。"+
        (v.masked?"对端地址已脱敏。":"")+"需核对外连进程和文件执行记录。").join("；")],
    ["解除后核验",recoveryStates[r.recovery?.state]],["限制结束",date(r.recovery?.ended_at)],
    ["效果复查",label(r.effect_status)],["恒脑复查判断",label(r.effect_judgement)],
    ["效果复查异常",label(r.effect_error)],
    ["复查引用日志",r.effect_evidence?.join("、")],
    ["目标重访",observation(r.recovery?.target)],["对照重访",observation(r.recovery?.control)],
    ["请求方法",r.guard_method],["响应状态",r.guard_status],
    ["调查异常",missingType && !unsupported?.length && !r.stage_review?.order_conflict &&
      r.stream_error==="unverified_chain"?"":label(r.stream_error)],
    ["提供的案例",r.memory_unavailable?"案例检索失败，未采用历史经验":r.suggested_cards?.join("、")],
    ["案例审核",r.feedback_unavailable?"审核状态暂不可用，恢复后可继续复核":""],
    ["引用核查",label(r.evidence_gap)],
    ["行为偏离",r.profile_deviations?.map(label).join("、")],
    ["恒脑调用次数",r.model_attempts],["平台返回码",r.platform_code],["计划重试",date(r.retry_at)],
    ["平台失败原因",label(r.platform_category)],["平台 HTTP 状态",r.http_status],
    ["首次排队",r.queue_seconds!=null?r.queue_seconds+" 秒":""],
    ["本次恒脑等待",r.model_wait_seconds!=null?r.model_wait_seconds+" 秒":""],
    ["结果校验拒收",rejectedResults(r.tool_timing)],
    ["已记录的 MCP 调用",r.tool_timing?.calls ? [
      r.tool_timing.calls+" 次，耗时合计 "+r.tool_timing.active_seconds+" 秒",
      "成功查日志 "+r.tool_timing.log_queries+" 次，空结果 "+r.tool_timing.empty+" 次，未新增编号 "+r.tool_timing.repeated+" 次",
      "工具失败 "+r.tool_timing.failed+" 次"
    ].join(" · "):""],
    ["工具参数错误",Object.entries(r.tool_timing?.parameter_issues || {}).map(
      ([reason,count])=>label(reason)+" "+count+" 次").join(" · ")],
    ["日志返回量",r.tool_timing?.measured ? [
      "已计量 "+r.tool_timing.measured+" 次，返回 "+r.tool_timing.rows+" 条",
      "新增 "+r.tool_timing.new_ids+" 条，已登记 "+r.tool_timing.known_rows+" 条",
      "部分重叠 "+r.tool_timing.partial+" 次"
    ].join(" · "):""],
    ["已记录的调用前后",r.tool_timing?.calls ? [
      "首次调用前 "+r.tool_timing.first_seconds+" 秒","最长调用间隔 "+r.tool_timing.longest_gap+" 秒",
      "末次调用后 "+r.tool_timing.tail_seconds+" 秒"
    ].join(" · "):""],
    ["恒脑连接耗时",r.transport ? [
      ["connect","建立连接"],["send","发送正文"],["headers","等待响应头"],["body","接收正文"]
    ].filter(([key])=>Number.isFinite(r.transport[key])).map(([key,name])=>
      name+" "+r.transport[key]+" 秒"+(r.transport.phase===key?"（未完成）":"")
    ).join(" · ") : ""],
    ["本地取证状态",reviewStatus(r,"local")],["跨采集点回读状态",reviewStatus(r,"network")],
    ["原请求超时后复核",r.late_review?[
      r.late_review.seconds!=null?"总等待 "+r.late_review.seconds+" 秒":"",
      label(r.late_review.status),label(r.late_review.diagnosis),label(r.late_review.error),
      "仅供查阅，不新增处置或案例"
    ].filter(Boolean).join(" · "):""],
    ["迟到引用",r.late_review?.evidence_log_ids?.join("、")],
    ["仅供对照",r.late_review?.context_ids?.join("、")],
    ["本地取证就绪",r.local_ready_seconds!=null?(r.local_before_dispatch?"入队后 ":"请求后 ")+r.local_ready_seconds+" 秒":""],
    ["本地研判",label(r.local_diagnosis)],["本地证据核验",check(r.local_verified)],
    ["登录初筛",r.local_login_pairs ? r.local_login_pairs+" 次认证失败，"+2*r.local_login_pairs+" 条配对日志" : ""],
    ["SSH 周期登录",r.ssh_cadence ? r.ssh_cadence.seconds+" 秒内 "+r.ssh_cadence.pairs+
      " 次成功登录均有对应连接，间隔中位数 "+r.ssh_cadence.interval+" 秒。需核对自动化任务授权。":""],
    ["恒脑成对引用",r.ssh_cadence && r.ssh_cited_pairs ? r.ssh_cited_pairs+" 对":""],
    ["本地原建议",label(r.local_original)],["本地复核建议",label(r.local_recommendation)],["待核实依据",label(r.local_evidence_gap)],
    ["只读复核编号",r.timeout_review?.case_id],["只读复核状态",label(r.timeout_review?.status)],
    ["复核开始",date(r.timeout_review?.started)],["复核完成",date(r.timeout_review?.finished)],
    ["补查校验拒收",rejectedResults(r.timeout_review?.tool_timing)],
    ["补查工具调用",reviewTiming(r.timeout_review?.tool_timing)],
    ["补查参数错误",Object.entries(r.timeout_review?.tool_timing?.parameter_issues || {}).map(
      ([reason,count])=>label(reason)+" "+count+" 次").join(" · ")],
    ["未采纳的补查原判",diagnosisLabel(r.timeout_review?.model_diagnosis)],
    ["复核诊断",diagnosisLabel(r.timeout_review?.diagnosis)],
    ["补查授权",confirmedScanReview(r.timeout_review)?"已核实本次扫描授权，原案记录保留。":""],
    ["复核异常",label(r.timeout_review?.evidence_gap || r.timeout_review?.error)],
    ["引用可确认的行为",rechecked],
    ["行为依据",rechecked?r.timeout_review.observations.log_ids.join("、"):""],
    ["本地回读事实",localFacts],
    ["本地记录编号",localFacts?r.timeout_review.local_observations.log_ids.join("、"):""],
    ["回读状态",r.timeout_review?.readback_error?"日志回读失败，保留原补查结果":""],
    ["复核耗时",r.timeout_review?.seconds!=null?r.timeout_review.seconds+" 秒":""],
    ["复核证据",r.timeout_review?.evidence_log_ids?.join("、")],
    ["先行限速调查编号",r.local_action_case],["恒脑与先行处置一致",check(r.early_agreement)],
    ["补查引用",r.supplemental_ids?.join("、")],
    ["本地取证步骤",r.local_tools?.map(label).join("、")],["本地引用日志",r.local_evidence?.join("、")],
    ["本地参考卡片",r.local_cards?.join("、")],
    ["恒脑复查",check(r.model_effect)],["候选案例",r.candidate],
    ["恒脑明确引用",r.memory_citations?.join("、") || (r.memory_reused?"已引用历史案例":"")],
    ["审核人",r.feedback?.reviewer],[r.feedback?.state==="recheck"?"原收录编号":"收录编号",r.feedback?.card_id],
    ["创建时间",date(r.started || r.created_at)],["审批截止",date(r.deadline)],["处置时间",date(r.executed_at)],
    ["申请时长上限",r.requested_duration_minutes?r.requested_duration_minutes+" 分钟":""],
    [r.action==="rate_limit"?"限速期限":"批准时长",r.duration_minutes?r.duration_minutes+" 分钟":""],
    ["执行期限",r.max_duration_minutes?r.max_duration_minutes+" 分钟":""],
    ["封禁依据",r.block_basis?.join("、")],
    ["到期时间",date(r.expires_at)],["解除时间",date(r.revoked_at)],["解除人",label(r.revoked_by)],
    ["解除原因",label(r.revoke_reason)],["审批人",label(r.approved_by || r.rejected_by)],
    ["通知类型",r.event_title],["入队时间",date(r.created)],["投递时间",date(r.sent)],
    ["尝试次数",r.attempts===undefined?"":String(r.attempts)],["最近错误",r.last_error],
    ["重试时间",r.status==="queued" && r.attempts ? date(r.due) : ""],
    ["审批时间",date(r.resolved_at)],["处理原因",r.reason || r.reject_reason],
    ["预期效果",r.expected_effect],["回滚方案",r.rollback_plan]
  ];
  const dl=el("dl");
  for(const [name,value] of fields) if(value) dl.append(el("dt",name),el("dd",value));
  return dl;
}
const reviewStates={queued:"待入库",published:"已收录",failed:"入库失败",rejected:"未收录",recheck:"授权回执已变更，待重新复核"};
for(const [field,title] of Object.entries({diagnosis:"诊断",evidence:"证据",response:"处置"})){
  const container=el("label",title), select=el("select");
  select.name=field;select.required=true;
  for(const [value,text] of [["","请选择"],["correct","正确"],["incorrect","错误"],["not_applicable","未执行"]]){
    if(value!=="not_applicable" || field==="response")select.add(new Option(text,value));
  }
  container.append(select);document.querySelector(".grades").append(container);
}
function adjustForm(){
  $("publish").disabled=$("publish").hidden=!["confirm","correct"].includes($("choice").value);
  $("why").hidden=$("why").querySelector("input").disabled=$("choice").value!=="correct";
  const edit=$("choice").value==="correct" && $("review").elements.evidence.value==="incorrect";
  for(const tick of $("details").querySelectorAll(".keep-log"))tick.hidden=tick.disabled=!edit;
  $("editEvidence").hidden=!edit;
  if(edit){
    const count=$("details").querySelectorAll(".keep-log:checked").length;
    $("editEvidence").textContent="选择保留的证据（"+count+" / "+current.r.detail.evidence.length+"）";
  }
  if($("keepHint"))$("keepHint").hidden=!edit;
}
$("editEvidence").onclick=()=>{
  $("keepHint").scrollIntoView({block:"start"});
  $("details").querySelector(".keep-log").focus({preventScroll:true});
};
$("choice").onchange=adjustForm;
$("review").elements.stage_decision.onchange=event=>{
  // 采纳补判意味着原诊断漏报。其余决定保留复核人已填写的评分。
  const fields=$("review").elements;
  if(event.target.value==="include"){
    fields.decision.value="correct";
    fields.diagnosis.value="incorrect";
  }
  adjustForm();
};
$("review").elements.evidence.onchange=adjustForm;
async function decide(r,decision,title) {
  const candidate=decision==="feedback";
  if(candidate){
    try{
      const detail=await api("/review/cases/"+encodeURIComponent(r.case_id));
      if(!credential||dialog.open)return;
      r={...r,detail,object_checks:detail.object_checks};
      $("category").hidden=$("category").querySelector("select").disabled=!detail.stream;
      $("destination").textContent=(detail.stream?"收录至实时调查专用库。":"收录至隔离演练库。")+"证据不足时取消并保留待审。";
    }catch(e){$("message").textContent=e.message;return;}
  }
  current={r,decision};
  $("review").reset(); $("error").textContent="";
  $("details").replaceChildren(description(r));
  $("assessment").disabled=$("assessment").hidden=!candidate;
  $("reason").hidden=$("reason").querySelector("textarea").disabled=candidate;
  if(candidate){
    const correction=r.detail.correction_only, fields=$("review").elements;
    const supplement=r.detail.supplement;
    $("stageChoice").hidden=fields.stage_decision.disabled=!supplement;
    if(supplement){
      $("destination").textContent="请核对各阶段的来源、账号和时间顺序。采纳补判时请选择修订后收录，并标记原诊断错误。";
      $("details").append(el("b","待核对的攻击顺序"),el("p",label(supplement.diagnosis)));
      if(supplement.path_revisit){
        const link=supplement.path_revisit;
        $("details").append(el("b","同一路径的拒绝与回访"),el("p",link.denied_id+" → "+link.followup_id));
      }
      if(supplement.login_pairs?.length){
        $("details").append(el("b","登录提交与认证失败"),el("p",
          supplement.login_pairs.map(pair=>pair.request_id+" ↔ "+pair.failure_id).join("、")));
      }
    }
    for(const [field,allowed] of Object.entries({
      decision:["correct","reject"],outcome:["benign"],diagnosis:["incorrect"],
      response:["not_applicable"],category:[r.detail.diagnosis.split("_After_")[0]]
    })){
      const choices=correction?allowed:r.detail.blocked_proposal?{
        decision:["correct","reject"],response:["incorrect"]
      }[field]:null;
      for(const opt of fields[field].options)opt.disabled=!!(choices && opt.value && !choices.includes(opt.value));
    }
    if(r.detail.blocked_proposal){
      fields.decision.value="correct";
      fields.response.value="incorrect";
      $("destination").textContent="原建议已被策略拒绝，未执行。请核对诊断和证据，说明处置错误及正确做法，或拒绝入库。";
    }
    if(correction){
      fields.category.value=r.detail.diagnosis.split("_After_")[0];
      $("destination").textContent="仅在核实为正常行为后收录误报纠错。证据不足时取消并保留待审。";
    }
    if(r.detail.review_block){
      $("destination").textContent=r.detail.review_block+"。可取消等待补证，或拒绝入库。";
      for(const opt of fields.decision.options)opt.disabled=!!opt.value && opt.value!=="reject";
      fields.decision.value="";
    }else if(r.object_checks?.some(c=>c.fact==="denied_completed")){
      for(const opt of fields.outcome.options)if(opt.value==="benign")opt.disabled=true;
      if(correction){
        $("destination").textContent="回执显示授权拒绝后仍执行。此案不能作为误报收录，请核对独立越权告警。";
        for(const opt of fields.decision.options)if(opt.value==="correct")opt.disabled=true;
      }
    }
    $("details").append(el("b","模型初判"),el("p",r.detail.conclusion),el("b","本案证据"));
    const history=r.detail.block_history;
    const rate=r.detail.rate_history;
    if(rate){
      $("details").append(el("p",(rate.provisional?"先行限速":"限速")+"期限 "+rate.minutes+" 分钟，实际生效 "+
        rate.active_seconds+" 秒。"+(rate.provisional || rate.active_seconds!==rate.minutes*60 || !r.detail.paired_recovery?
          "本次记录不能作为常规限速建议。":"")));
    }
    if(history){
      $("details").append(el("p",label(history.action)+"批准 "+history.approved_minutes+
        " 分钟，按台账计生效 "+history.active_seconds+" 秒。"+
        (history.active_seconds<history.requested_minutes*60?"本次结果只证明实际生效期间的效果。":"")));
    }
    const hint=el("p","勾选纠错卡要保留的证据，至少保留一条。原调查记录不变。");
    hint.id="keepHint";$("details").append(hint);
    for(const row of r.detail.evidence){
      const line=el("label");line.className="log-line";
      const tick=el("input");tick.type="checkbox";tick.className="keep-log";tick.value=row.log_id;tick.checked=true;
      tick.onchange=adjustForm;
      tick.setAttribute("aria-label","保留 "+row.log_id);
      line.append(tick,el("span",[row.log_id,date(row.timestamp),row.log_source,row.src_ip,row.action,row.uri_or_target,row.status_code,
        row.cited?"已引用":"未引用",r.detail.correction_anchors?.includes(row.log_id)?"调查触发记录":"",
        supplement?.log_ids.includes(row.log_id)?"补判证据":""]
        .filter(x=>x!=null && x!=="").join(" · ")));
      $("details").append(line);
      if(row.capture_id)$("details").append(el("code","PCAP · "+row.capture_id));
    }
    adjustForm();
  }
  $("dialogTitle").textContent=title;
  $("confirm").textContent="确认"+title;
  $("approval").hidden=$("approval").disabled=decision!=="approve";
  const duration=$("review").elements.duration_minutes;
  $("blockTime").hidden=duration.disabled=decision!=="approve" || !["block_ip","block_ip_short_term"].includes(r.action);
  duration.max=r.requested_duration_minutes || "";
  duration.placeholder=r.requested_duration_minutes ? "留空按策略执行，最多 "+r.requested_duration_minutes+" 分钟" : "留空按策略执行";
  duration.value="";
  dialog.showModal();
}
function ingressText(result) {
  if (!result) return "最近 60 项流式日志调查。执行记录和业务效果分别核对。";
  const info = {
    ok:"恒脑公网回访入口可达",
    stale:"入口检查记录已过期，请核对巡检服务",
    timeout:"公网回访超时",
    connection_error:"公网回访连接失败",
    http_error:"公网入口返回异常状态码",
    invalid_response:"公网入口未返回预期服务信息"
  };
  const wait = ["ok","stale"].includes(result.status) ? "" : "，暂停新恒脑请求，继续本地核查";
  return info[result.status]+wait+"。最近检查 "+date(result.checked);
}
function sourceText(s) {
  if(!s)return "采集统计暂不可用";
  const counts="近 30 分钟入库 · 网站访问 "+s.web+" 条 · SSH 认证 "+s.ssh_auth+
    " 条 · 22 端口入站连接 "+s.ssh_connections+" 条";
  if(!s.ssh_auth && !s.ssh_connections)return counts+"。暂无 SSH 记录";
  if(!s.ssh_auth)return counts+"。缺少 SSH 认证记录";
  if(!s.ssh_connections)return counts+"。缺少 22 端口入站连接记录";
  if(!s.common_assets)return counts+"。认证与连接分属不同资产";
  return counts+"。"+s.common_assets+" 台资产同时有两类记录";
}
function render() {
  if(!data) return;
  const nav=document.querySelector("nav"), list=$("records");
  const expanded=new Set([...list.querySelectorAll("details[open]")].map(d=>d.dataset.id));
  list.replaceChildren(); nav.replaceChildren();
  $("casePages")?.remove();
  for(const [id,title] of Object.entries(tabs)){
    const count=id==="backlog"?data.case_page?.total:data[id]?.length;
    const button=el("button",title+(count==null?"":"  "+count));
    button.setAttribute("aria-pressed",String(tab===id));
    button.onclick=()=>{
      tab=id; $("search").value="";
      if(id==="backlog")openPage(1);
      render();
    };
    nav.append(button);
  }
  $("title").textContent=tabs[tab];
  $("search").placeholder=tab==="backlog"?"搜索本页案例":"搜索编号、来源或证据";
  $("intro").textContent=tab==="patrol"?"隔离靶机最近 60 项调查。待复核案例暂不参与检索。":"展开记录查看证据编号和处理详情。";
  if(tab==="notifications")$("intro").textContent="最近 100 条通知。已投递表示邮件服务器已接收。";
  if(tab==="stream")$("intro").textContent=sourceText(data.stream_sources)+"。"+ingressText(data.stream_ingress);
  if(tab==="backlog"){
    if(!data.case_page){
      $("intro").textContent=data.case_page===null?"审核状态暂不可用，请刷新。":"正在读取待审案例";
      return;
    }
    const {page,pages,total}=data.case_page;
    $("intro").textContent="实时调查共 "+total+" 条待审，优先显示疑似误报和已处置案例。审核通过后才参与检索。";
    if(pages>1){
      const controls=el("div");controls.className="actions";
      for(const offset of [-1,1]){
        const b=el("button",offset<0?"上一页":"下一页");
        b.disabled=page+offset<1 || page+offset>pages;
        b.onclick=()=>openPage(page+offset);
        if(offset>0)controls.append(el("span","第 "+page+" / "+pages+" 页"));
        controls.append(b);
      }
      list.before(controls);
      controls.id="casePages";
    }
  }
  if(!data[tab]){$("intro").textContent=tab==="notifications"?"通知记录读取失败":tab==="stream"?"未接入实时调查库":data.patrol_error || "未接入巡检库";return;}
  const query=$("search").value.trim().toLowerCase();
  for(const r of data[tab]){
    if(query && !JSON.stringify(r).toLowerCase().includes(query)) continue;
    const d=el("details"), summary=el("summary");
    d.dataset.id=tab+(r.source_kind ? r.source_kind+r.rowid : r.action_id || r.approval_id || r.case_id);
    d.open=expanded.has(d.dataset.id);
    const badge=el("b",r.feedback ? reviewStates[r.feedback.state] :
      r.expired ? "已到期" : label(r.phase || r.state || r.lifecycle || r.status));
    if(r.expired || r.status==="failed" || tab==="pending" || (r.state==="needs_review" && !r.feedback)) badge.className="attention";
    const localAlert=r.local_alert && (r.diagnosis_source==="local" ||
      (r.state==="investigating" && (!r.diagnosis || r.diagnosis==="unknown")));
    const pendingObjects=r.local_alert?.observation==="object_followup" &&
      (localAlert || r.diagnosis==="insufficient_evidence");
    if(pendingObjects && !r.feedback) badge.className="attention";
    const breach=r.audit_risk==="HIGH" || r.object_checks?.some(c=>c.fact==="denied_completed");
    const conflict=r.object_checks?.some(c=>c.fact==="audit_conflict");
    if(breach || conflict) badge.className="attention";
    const title=breach ? "授权拒绝后仍执行 · 查看关联回执" : conflict ? "对象授权回执冲突" :
      r.audit_risk==="MEDIUM" ? "连续越权尝试 · 已拦截" :
      r.ssh_cadence ? "SSH 周期登录 · 授权待核实" :
      pendingObjects ? "批量提交后回查关联对象 · 权限待核实" :
      localAlert && r.local_alert.session_access_ids ? "跨站脚本后会话换源 · 权限待核实" :
      localAlert ? "本地告警 · "+label(r.local_alert.diagnosis) :
      r.event_title || (r.diagnosis==="unknown" && recoverySummary(r)) || label(r.action || r.diagnosis);
    summary.append(badge,el("code",r.case_id || r.action_id),el("span",title),el("code",r.created ? date(r.created) : r.target || r.source));
    d.append(summary,description(r));
    const actions=el("div");actions.className="actions";
    const option=(id,title)=>{
      const b=el("button",title);
      if(id==="approve") b.className="primary";
      b.onclick=()=>decide(r,id,title);actions.append(b);
    };
    if(tab==="pending" && !r.expired){option("reject","拒绝申请");option("approve","批准执行");}
    if(tab==="active" && r.case_id && !r.expired)option("revoke","提前解除");
    if((!r.feedback || r.feedback.state==="recheck") && !r.feedback_unavailable){
      if(["patrol","stream","backlog"].includes(tab) && r.candidate)option("feedback","复核案例");
      if(["stream","backlog"].includes(tab) && r.correction_only)option("feedback","复核疑似误报");
    }
    if(actions.childElementCount) d.append(actions);
    list.append(d);
  }
  if(!list.childElementCount)list.append(el("p",query?"没有符合条件的记录":"暂无记录"));
}
let refreshing=0, lastRefresh=0;
let casePage=1;
function openPage(page){
  casePage=page;
  $("search").value="";
  refresh();
}
async function refresh(first=false){
  const ticket=++generation;
  refreshing++;
  lastRefresh=performance.now();
  try {
    const backlog=!first && tab==="backlog";
    const result=await api("/review/state"+(backlog?"?case_page="+casePage:""));
    if(ticket!==generation)return;
    if(result.case_page){
      result.backlog=result.case_page.items;
      casePage=result.case_page.page;
    }else if(!backlog){
      delete result.case_page;
    }
    data=result;
    if(first){
      tab=data.pending.length?"pending":data.patrol?"patrol":"active";
      const [section,ref]=location.hash.slice(1).split("/");
      if(ref && Object.hasOwn(tabs,section)){
        let id;
        try{id=decodeURIComponent(ref);}catch{id="";}
        const match=r=>[r.case_id,r.approval_id,r.action_id].includes(id);
        const destination=[section,"history","revoked","active","notifications"].find(k=>data[k]?.some(match));
        if(id && destination){tab=destination;$("search").value=id;}
      }
    }
    $("login").hidden=true;$("logout").hidden=$("board").hidden=false;
    $("identity").textContent=data.reviewer;
    $("updated").textContent=date(data.updated);
    $("message").textContent="";render();
    if(first && $("search").value && $("records").querySelector("details")) $("records").querySelector("details").open=true;
  }catch(e){
    if(first)credential="";
    if(ticket===generation || !credential)$("message").textContent=e.message;
  }finally{refreshing--;}
}
$("login").onsubmit=e=>{
  e.preventDefault();credential=$("token").value.trim();$("token").value="";refresh(true);
};
$("review").onsubmit=async e=>{
  e.preventDefault();
  if(busy || !current)return;
  const {r,decision}=current;
  const body=Object.fromEntries(new FormData($("review")));
  if(body.duration_minutes) body.duration_minutes=Number(body.duration_minutes);
  else delete body.duration_minutes;
  let path="/tools/approve_response";
  if(decision==="feedback"){
    path="/review/cases/"+encodeURIComponent(r.case_id);
    body.snapshot=r.detail.snapshot;
    if(body.decision==="correct" && body.evidence==="incorrect"){
      body.retained_evidence=Array.from($("details").querySelectorAll(".keep-log:checked"),item=>item.value);
      if(!body.retained_evidence.length){$("error").textContent="请至少保留一条证据。";return;}
    }
  }else{
    body.case_id=r.case_id;
    if(decision==="revoke"){body.action_id=r.action_id;path="/tools/revoke_response";}
    else Object.assign(body,{approval_id:r.approval_id,decision});
  }
  busy=$("confirm").disabled=true;
  try{
    await api(path,body);
    dialog.close(); current=null;
    if(tab!=="backlog"){
      tab=decision==="feedback"?(r.detail.stream?"stream":"patrol"):decision==="revoke"?"revoked":decision==="approve"?"active":"history";
    }
    $("search").value="";await refresh();
  }catch(e){$(dialog.open?"error":"message").textContent=e.message;}
  finally{busy=$("confirm").disabled=false;}
};
$("cancel").onclick=()=>dialog.close();
$("logout").onclick=exit;$("search").oninput=render;$("refresh").onclick=()=>refresh();
window.addEventListener("pagehide",exit);
// 仅前台实时调查页加快刷新。请求未完成、正在审批或标签页隐藏时不叠加自动查询。
setInterval(()=>{
  if(!data || document.hidden || dialog.open || busy || refreshing)return;
  if(performance.now()-lastRefresh >= (tab==="stream"?3000:15000))refresh();
},500);
