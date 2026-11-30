sec7-chips-cookie
=================

审计发现 A-1：属性名大小写混写时 Secure 与 Partitioned 被当成未知属性，分区要求整条失效；同名属性写两遍时后值覆盖前值且不留记录，未知属性被静默丢弃，SameSite 填了非法值也原样保留，Max-Age 写 +5 还能当会话 cookie 存下来。审计发现 A-2：分区键里的祖先站点没折小写、没去默认端口、重复祖先也照收，同一条链路能得到多个键。审计发现 A-3：分区写入只查 SameSite=None 不查 Secure，同一分区满 8 条后还能再写第 9 条，同名覆盖变成追加以致分区无限增长。审计发现 A-4：读取不限定分区，A 站分区能读到 B 站的同名 cookie；恰好到期那一秒的记录被提前清掉。

约定：属性名折小写后匹配，认 secure、httponly、partitioned、samesite、max-age、path，未知名记 unknown:<名>，重名取第一个并记 duplicate:<名>，告警去重升序；SameSite 缺省 lax，非法记 samesite-invalid 并回退 lax；Max-Age 缺省视为会话，会话时长 3600 秒，负值或零在写入时以 already-expired 拒绝，非法文本记 max-age-invalid 并回落会话；path 缺省 /。分区键为「站点|祖先,祖先」，站点与每个祖先都按 https 归一（折小写、去尾点、省略 443 端口），祖先按首次出现去重保序。分区写入必须同时满足 Secure 与 SameSite=None，缺失分别以 partition-requires-secure、partition-requires-none 拒绝且不改状态。每分区上限 8 条，按不同名计数，同名写入就地替换并保持原有位置，超额以 quota-exceeded 拒绝。读取只在一个分区内进行，跨分区同名互不可见，到期当秒仍可读，超过才失效。清理只删过期记录并连带删除空分区，重复清理不再产出，返回按字典序的「分区|名」列表。汇总给出分区数、记录数与各分区计数，且不修改入参。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |