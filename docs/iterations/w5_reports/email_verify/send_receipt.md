# 邮件通知闭环 · 真实发信核验回执（脱敏）

- 核验时间：2026-12-14 22:56:34（UTC+8）
- 发件 / 收件：`3260***791@qq.com`（同一受控个人测试邮箱，未群发、未抄送任何组员）
- 通道：`smtplib.SMTP_SSL` → `smtp.qq.com:465`；授权码仅通过进程环境变量注入，**未写入仓库、未出现在任何提交与日志中**
- 触发方式：`python src/operations/email_notifier.py --send --to 3260***791@qq.com`

## 投递结果

| 邮件类型 | 主题 | 返回状态 | 尝试次数 | 拒收 |
| --- | --- | --- | ---: | --- |
| 安全告警（待审批） | `[恒脑告警][HIGH]【待审批】 EVAL-CHAIN-001 SQL_Injection_After_Brute_Force` | `sent` | 1 | 无 |
| 高危处置审批 | 恒脑高危处置审批（`APR-CHAIN-CASE-01-001` / `block_ip` / `198.51.100.23`） | `sent` | 1 | 无 |
| 处置解除回执 | 恒脑处置解除回执（`ACT-CHAIN-CASE-01-001`） | `sent` | 1 | 无 |

三封均为首次投递成功，`refused_recipients` 为空，无重试。

## 归档件

| 文件 | 说明 |
| --- | --- |
| [alert_EVAL-CHAIN-001_20261214-225649.html](rendered/alert_EVAL-CHAIN-001_20261214-225649.html) | 告警邮件实际发送的 HTML 正文 |
| [approval_request_CHAIN-CASE-01_20261214-225649.html](rendered/approval_request_CHAIN-CASE-01_20261214-225649.html) | 审批请求邮件 HTML 正文 |
| [action_revoked_CHAIN-CASE-01_20261214-225649.html](rendered/action_revoked_CHAIN-CASE-01_20261214-225649.html) | 解除回执邮件 HTML 正文 |
| [inbox_alert_redacted.png](inbox_alert_redacted.png) | 收件箱实收截图（告警邮件，发件人/收件人已打码） |
| [inbox_approval_redacted.png](inbox_approval_redacted.png) | 收件箱实收截图（审批邮件，发件人/收件人已打码） |
| [inbox_revoked_redacted.png](inbox_revoked_redacted.png) | 收件箱实收截图（解除回执，发件人/收件人已打码） |

三张截图均在收件箱侧拍摄，覆盖「发件人 / 收件人」两行，正文标题、案例编号、时间与内容完整可见。

## 边界说明

- 邮件正文使用 `SAMPLE_ALERT_DATA` / `SAMPLE_APPROVAL_DATA` / `SAMPLE_REVOKED_DATA` 示例数据，不涉及真实生产日志与人员信息。
- 授权码属敏感凭据，核验完成后应到 QQ 邮箱「账号与安全」重新生成，使本次授权码失效。
- 收件箱截图由负责人在个人邮箱侧补拍，仅用于答辩演示，不纳入仓库（避免泄露个人邮箱地址）。
