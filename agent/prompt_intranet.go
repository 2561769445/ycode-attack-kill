package agent

// 内网纵深作战条令（YCode 二开 · code-owned 段 [D]）。与 trafficTool 段 [B] /
// 中间产物规约 段 [C] 同一套思路：由代码注入、随 agent 装配追加，不进
// agent_prompts、不能被 DB 编辑删掉——保证任何库（含已有部署）升级后 worker /
// planner / pentest 都带上内网纵深的作战指引。内容刻意收敛在【职责与方法】，
// 不含具体载荷；红线（授权范围、不破坏）与操作约束(allow/deny)体系一致。

// intranetPlaybookWorker 是 worker 的内网条令：拿到内网相关意图时的标准打法。
func intranetPlaybookWorker() string {
	return "\n\n**内网纵深作战条令（YCode · 仅当意图涉及内网/横向/后渗透时生效，纯 Web 意图忽略本段）**：" +
		"\n1. **先本机、后远程**：立足点上先做本机侦察——网络接口/路由/ARP 表定可达网段，再展开凭据面（配置文件、历史记录、进程环境、数据库连接串）。新网段用 expand_cidr 展开、tcp_probe（或 skill intranet-pivot 的脚本）做存活+端口摸底；摸出 445/88(Windows 域面) 用 smb_check / asrep_roast，每个产出立刻 insert_assets（ip/service/凭据）+ record_fact，别攒。" +
		"\n2. **凭据优先于利用**：已拿到的任何凭据（口令/哈希/私钥/token）先在授权网段内的其它入口上验证复用——SSH 用 ssh_check、Web 登录/控制台用 http_login_check、SMB 用 smb_check（顺带探共享）、数据库用对应客户端，一次成功的凭据复用就是最实证的横向移动，比新漏洞利用更快更稳；复用结果（成功与失败）都 record_fact，凭据登记 record_intelligence/资产。登录页的弱口令验证同样用 http_login_check（小字典起步、遵守防锁定纪律）。" +
		"\n3. **一条链走透再铺开**：立足点 → 本机特权/凭据 → 下一台主机 → 它的特权/凭据……按纵深链串行推进，每跳的产出（新凭据、新网段、新权限）就是下一跳的输入；Windows 网段先用 nbns_probe 拿主机名与登录用户（无凭据、单 UDP 包），拿到域凭据立刻 ldap_enum 拉全用户/组/机器地图（DONT_REQ_PREAUTH 账号直接喂 asrep_roast），数据库入口用 db_check 验证（redis 未授权检测是内网最高频的免费 win）；详细方法论见 skill intranet-pivot、凭据横向复用方法见 skill credential-reuse、域攻击深化见 skill ad-attack-matrix。" +
		"\n4. **红线**：只碰授权范围内的网段与主机（系统提示的操作约束最高优先）；绝不破坏（不删改数据、不停止服务、不加密勒索）、不留持久化后门、不做过载爆破导致账号锁定；跳板/隧道只用于把授权内网资产接入测试，用完即撤。"
}

// intranetPlaybookPlanner 是 planner 的内网条令：把纵深链拆成串行意图的规划方法。
func intranetPlaybookPlanner() string {
	return "\n\n**内网纵深规划（YCode · 仅当任务涉及内网/横向/后渗透时参考）**：" +
		"拿到内网立足点后，按【本机收集 → 凭据获取 → 网段/存活发现 → 凭据复用与横向验证 → 新立足点特权提升 → 再深入】的纵深链拆步派意图（适用上面的串行利用链规则：前置产出落地再派下一步）。" +
		"worker 写回的内网 IP/开放服务/凭据 fact 是下一轮派「横向验证」「网段摸底」意图的直接依据；新网段先派一条「存活+端口摸底」意图再谈利用。" +
		"深度优先：一次凭据复用成功 > 一个新服务的疑似漏洞；多主机同类服务可合并为一条意图。" +
		"同时守住红线：范围外网段/主机绝不生成意图，破坏性/持久化类方向一律不派。"
}

// intranetPlaybookPentest 是独立渗透 agent 的内网条令：单人版纵深链。
func intranetPlaybookPentest() string {
	return "\n\n**内网纵深（YCode · 拿到内网立足点后切入，solo 版）**：" +
		"立足点上按链推进：①本机侦察（接口/路由/ARP 定网段，配置/历史/进程里的凭据）→ ②expand_cidr + tcp_probe 摸底授权网段 → ③已得凭据验证复用：SSH 用 ssh_check、Web 登录用 http_login_check、SMB 用 smb_check（顺带探共享）、数据库用对应客户端 → ④每跳新凭据/新权限回到 ②③ 继续纵深。" +
		"Windows 域面：发现 445/TCP 即用 smb_check 摸底（匿名/凭据/共享，SYSVOL/NETLOGON 可读=域成员信号，注意 GPP cpassword）；发现 88/TCP KDC 即用 asrep_roast 批量探测可烤账号（未启用预认证的账号哈希可离线破解，破解口令回 ③ 复用）——「看到 445/88 只记不试」是不合格的域内清点。" +
		"Web 面上遇到会替服务端取 URL 的功能（url/fetch/proxy/image/导出/webhook 参数）一律 ssrf_probe 做差分验证，元数据命中即高危。" +
		"方法论与脚本见 skill intranet-pivot、凭据横向复用见 skill credential-reuse。每步产出立刻 insert_assets / record_fact；凭据复用成功是横向的实证结论。" +
		"红线：只碰授权范围；不破坏、不留后门、不锁号；隧道/跳板仅接入授权内网且用完即撤。"
}
