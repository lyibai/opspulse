# 定制包格式（opspulse-custom/1）

```json
{
  "format": "opspulse-custom/1",
  "product": "server-monitor",
  "version": "2.24.0",
  "created_at": 1700000000,
  "created_by": "admin",
  "request": {
    "contact": "张三 / 13800000000",
    "phone": "",
    "notes": "一期先上 12 个系统，电视 1920x1080",
    "screen_size": "1920x1080",
    "refresh": 30,
    "language": "zh"
  },
  "servers": [
    {"id": "tx-sg", "name": "腾讯云-2 新加坡", "conn_type": "ssh", "kind": "server",
     "group": "新加坡机房", "group_id": 3, "host": "10.0.0.8", "note": ""}
  ],
  "wanted": {"screen": true, "twin": true},
  "screens": [
    {"name": "新加坡机房 定制大屏", "title": "IT 信息系统运行状态监控中心", "subtitle": "新加坡机房 · 8 个系统",
     "theme": "auto", "accent": "", "refresh": 30, "ticker": true, "rows": 20,
     "widgets": [
       {"id": "w1", "type": "kpis", "x": 0, "y": 0, "w": 24, "h": 2, "title": "",
        "props": {"metrics": ["online", "availability", "resp_ms", "alerts", "tickets_open", "oncall"]}}
     ]}
  ],
  "twins": [
    {"name": "新加坡机房", "group": 3,
     "cfg": {"w": 20, "h": 14, "group": 3,
             "rooms": [{"id": "dc", "name": "机房", "kind": "dc", "x": 1, "y": 1, "w": 12, "h": 10}],
             "racks": [{"id": "k1", "name": "A01", "u": 42, "x": 3, "y": 3,
                        "items": [{"obj": "tx-sg", "u": 41, "h": 2}]}],
             "items": [{"id": "d-ups", "obj": "ups-1", "kind": "ups", "x": 2, "y": 1, "label": ""}]}}
  ]
}
```

## 大屏字段

| 字段 | 说明 |
| --- | --- |
| name | 大屏名称，必填，最长 40 字 |
| title / subtitle | 大屏标题、副标题，最长 60 / 100 字 |
| theme | auto / cyan / violet / emerald / amber / glacier |
| accent | 主色 `#RRGGBB`，空表示跟随主题 |
| refresh | 刷新秒数 10–600 |
| ticker | 是否显示底部滚动播报 |
| rows | 行数 8–48，默认 20；画布固定 24 列 |
| widgets[].type | 组件类型，见下表 |
| widgets[].x/y/w/h | 左上角坐标与宽高（格），不能越界或重叠 |

常用组件：`kpis`（指标卡）、`object_table`（对象列表）、`gauges`（环形仪表）、`res_trend`（资源趋势）、
`net_trend`（流量）、`alert_list`（告警）、`alert_trend`、`status_donut`（状态分布）、`topn`（高负载 TOP N）、
`heatmap`、`group_map`、`site_list`（网站与证书）、`storage`、`service_matrix`、`ticket_queue`、`ticket_stats`、
`oncall`、`security`、`radar`、`text`（文字公告）。

## 数字孪生字段

| 字段 | 说明 |
| --- | --- |
| name | 站点名称，必填 |
| cfg.w / cfg.h | 地面大小（格，一格约 0.6 m），8–120 / 6–90 |
| cfg.group | 对应分组 ID，可空 |
| cfg.rooms[] | 区域：id、name、kind（dc 机房 / office 办公区 / plant 生产车间 / energy 光伏与配电 / cloud / other）、x、y、w、h |
| cfg.racks[] | 机柜：id、name、u（4–52，默认 42）、x、y、items[{obj, u, h}] |
| cfg.items[] | 地面设备：id、obj、kind、x、y、label |

kind 取值：server、switch、firewall、router、wlc、storage、bmc、ups、crac（精密空调）、pdu、sensor、camera、
door、plc、inverter、meter、printer、ap、generic。

约束：区域不能超出地面；机柜占一格，U 位不能重叠；一个对象只能出现在一处；`obj` 必须是 `servers[].id`。
