# Editions and product lines / 版本与产品线

Developer / 开发者: Lyibai.com

## 1. Licence editions / 许可版本

Every edition contains every feature. A licence controls how many monitored objects are collected, for how long the
licence runs and until when updates and support are included.
所有版本功能相同。许可证决定可采集的监控对象数量、许可期限，以及更新和技术支持的截止日期。

| Edition / 版本 | Monitored objects / 监控对象 | Licence file / 许可证文件 | Notes / 说明 |
|---|---|---|---|
| Free / 免费版 | up to 5 per installation / 每套最多 5 台 | not needed / 不需要 | own internal use / 仅限自身内部使用 |
| Professional / 专业版 | as stated in the licence / 按许可证载明数量 | signed by Lyibai.com / 由 Lyibai.com 签发 | term and support date in the licence / 期限与支持截止日见许可证 |
| Enterprise / 企业版 | as stated in the licence, may be unlimited / 按许可证载明，可不限 | signed by Lyibai.com / 由 Lyibai.com 签发 | term and support date in the licence / 期限与支持截止日见许可证 |

- "Monitored object" = an enabled server or device (Linux, Windows, network device over SNMP, UPS, air conditioning,
  PDU, camera, door controller, PLC, inverter, meter, printer, BMC …). Websites and certificates are not counted.
  “监控对象”指已启用的服务器或设备；网站与证书检查不计数。
- When more objects are enabled than the licence allows, the first objects in display order are collected and the
  console shows a warning; nothing is deleted. 超出许可数量时，按显示顺序采集前 N 个对象并提示，不删除任何数据。
- A licence is bound to one installation at a time, not to hardware. 一份许可证同一时间只能用于一套安装，不绑定硬件。
- Differences between Professional and Enterprise (object count, term, support level) are set in the order.
  专业版与企业版的差别（数量、期限、支持级别）以订单为准。Prices: [待补充：价格表].

## 2. Product lines by scale / 按规模的产品线

The same licence works on every line. Choose the line by the number of objects; numbers come from the load tests in
`docs/loadtest/` (simulated objects, one server; see SYSTEM-REQUIREMENTS.md for the hardware).
同一许可证适用于所有产品线，按监控规模选择；数字来自 `docs/loadtest/` 的压测报告。

| | Standard 1.6 / 标准版 | Scale 1000 · 1.7 / 千台版 | Scale 5000 · 2.0 / 五千台版 |
|---|---|---|---|
| Branch / 分支 | `release/1.6` | `scale-1000` | `scale-5000` |
| Objects / 规模 | up to ~200 / 约 200 台以内 | up to 1,000 / 1000 台以内 | 1,000 – 5,000 |
| Collection / 采集 | central, one round every 5 min; a hung object delays the round / 中心轮询，超时设备会拖慢整轮 | central scheduler, results written as they arrive, back-off for failing objects / 中心调度，结果即到即写，失败退避 | central scheduler plus remote collector nodes per site / 中心调度 + 各站点采集节点 |
| Database / 数据库 | SQLite (one file) / 单文件 | SQLite, hourly detail, shared API cache / 小时明细、接口缓存 | SQLite (WAL) + read workers, incremental overview, warm standby / 读取进程、增量概览、热备 |
| Alert storms / 告警风暴 | maintenance windows / 维护窗口 | + upstream device suppression / + 上游设备抑制 | + node-offline suppression, 40 lines per message / + 节点离线抑制、单条通知最多 40 行 |
| Load test / 压测 | 100: pass · 300: history API 4 s · 1000: fail / 100 通过 · 300 历史接口 4 秒 · 1000 不通过 | 1000: pass / 1000 通过 | 5000: pass (10 nodes, 2 read workers) / 5000 通过 |

Moving up a line is an in-place upgrade (UPGRADE.md); data, accounts, settings and the licence are kept.
升级到更高产品线为原地升级，数据、账号、设置和许可证均保留。
