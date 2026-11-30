sec7-chips-cookie
=================

审计记录 A-1：属性名大小写混写时，Secure 和 Partitioned 被当成未知属性，分区要求整条失效；同名属性写两遍，后值盖前值还不留记录；未知属性静默丢弃；SameSite 填了非法值也原样保留；Max-Age 写 +5 照样能当会话 cookie 存下来。

审计记录 A-2：分区键里的祖先站点没折小写，默认端口没去掉，重复祖先也照收，同一条链路能算出好几个键。A-3：分区写入只查 SameSite=None 不查 Secure；同一分区满 8 条还能再写第 9 条；同名覆盖变成追加，分区无限长。A-4：读取不限分区，A 站分区能读到 B 站的同名 cookie；恰好到期那一秒的记录被提前清掉。

约定：属性名折小写后再匹配，认 secure、httponly、partitioned、samesite、max-age、path，未知名记 unknown:<名>，重名取第一个并记 duplicate:<名>，告警去重升序。SameSite 缺省 lax，非法记 samesite-invalid 并回退 lax。Max-Age 缺省视为会话，会话时长 3600 秒；负值或零在写入时以 already-expired 拒绝，非法文本记 max-age-invalid 并回落会话；path 缺省 /。分区键是站点加一条竖线再加祖先串，祖先之间用逗号隔开，站点和每个祖先都按 https 归一，折小写、去尾点、省略 443 端口，祖先按首次出现去重保序。分区写入要同时满足 Secure 与 SameSite=None，缺哪个分别以 partition-requires-secure、partition-requires-none 拒绝，且不改状态。每分区上限 8 条，按不同名计数，同名写入就地替换并保持原位置，超额以 quota-exceeded 拒绝。读取只在一个分区内进行，跨分区同名互不可见；到期当秒还能读，超过才失效。清理只删过期记录，连带删掉空分区，重复清理不再产出，返回按字典序排好的分区加竖线加名列表。汇总给出分区数、记录数和各分区计数，入参不改。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |