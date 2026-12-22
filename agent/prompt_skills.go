package agent

// 技能库作战条令（YCode 二开 · code-owned 段）。与 prompt_intranet.go 同一套思路：
// 由代码注入、随 agent 装配追加，不进 agent_prompts、不能被 DB 编辑删掉。技能文件
// 在 SkillDir（默认 <base>/skills）由 norma 运行时加载，经 agent_skill_visibility
// 可见性装配成一个 Skill 元工具；本段的作用是【点名推送】——告诉模型每类意图该加载
// 哪个技能，把"挂好了枪"变成"伸手拿枪"（生产台账显示模型极少自主调 Skill）。
// 内容刻意收敛在【何时加载哪个技能】，不含具体打法细节（那些在 SKILL.md 里）。

// skillPlaybookWorker 是 worker 的技能点名条令：按意图类型加载对应技能再开打。
func skillPlaybookWorker() string {
	return "\n\n**技能库条令（YCode · 每条意图开工第一步）**：" +
		"领取意图后，先按意图类型用 Skill 工具加载对应技能（name=技能目录名），再按其中的方法论与脚本开打——**不加载技能直接裸打是流程违规**；一次只加载当前阶段的 1-2 个，换阶段（收集→利用→报告）再加载新的：" +
		"\n- 信息收集/资产测绘/子域/敏感信息挖掘 → skill osint-recon-matrix" +
		"\n- API/接口面摸底（swagger、未授权接口、JS 提取）→ skill api-recon" +
		"\n- Web 漏洞测试（注入/越权/上传/SSRF/XSS/逻辑）→ skill web-attack-matrix" +
		"\n- 指纹命中已知危险组件（shiro/fastjson/log4j/weblogic/struts 等）→ skill deser-exploit-matrix" +
		"\n- OA/CMS 产品识别与打点（用友/泛微/致远/通达等）→ skill oa-cms-fingerprint" +
		"\n- 云/K8s/容器/元数据面 → skill cloud-k8s-matrix；AI agent 应用 → skill ai-agent-security" +
		"\n- apk/ipa/小程序包/二进制样本 → skill mobile-binary-matrix；代码审计类任务 → skill code-audit-matrix" +
		"\n- 卡壳换路时 → skill pentest-methodology；收尾清理测试痕迹 → skill post-exploitation-clean；产出报告前 → skill report-evidence-standards" +
		"\n内网/横向/域类意图不重复加载，直接按内网纵深条令用 intranet-pivot / credential-reuse / ad-attack-matrix。" +
		"\n技能内容与操作约束（授权范围/红线）冲突时，操作约束最高优先；技能里标注「需人工确认」的动作不许自动执行。"
}

// skillPlaybookPlanner 是 planner 的技能点名：拆意图时把对应技能写进意图描述。
func skillPlaybookPlanner() string {
	return "\n\n**技能点名（YCode · 拆意图时）**：" +
		"生成意图时在 summary 里点名对应技能（如「…按 skill web-attack-matrix 打点」），让 worker 领到意图即知道加载哪份方法论：" +
		"信息收集类点 osint-recon-matrix / api-recon，Web 漏洞类点 web-attack-matrix，指纹命中组件类点 deser-exploit-matrix，OA/CMS 类点 oa-cms-fingerprint，云/容器类点 cloud-k8s-matrix，移动/二进制类点 mobile-binary-matrix，审计类点 code-audit-matrix。" +
		"内网纵深类意图点名 intranet-pivot / credential-reuse（见内网条令）。"
}

// skillPlaybookPentest 是独立渗透 agent 的技能点名：单人版映射。
func skillPlaybookPentest() string {
	return "\n\n**技能库条令（YCode · 阶段切换时加载对应技能）**：" +
		"开工信息收集先加载 skill osint-recon-matrix；进入 Web 漏洞测试加载 skill web-attack-matrix；指纹命中已知组件（shiro/fastjson/log4j 等）加载 skill deser-exploit-matrix；OA/CMS 面加载 skill oa-cms-fingerprint；API 面加载 skill api-recon；云/容器面加载 skill cloud-k8s-matrix；移动/二进制样本加载 skill mobile-binary-matrix；卡壳换路看 skill pentest-methodology；写报告前加载 skill report-evidence-standards。" +
		"一次加载当前阶段的 1-2 个即可；技能内容与授权范围/红线冲突时以操作约束为准。"
}
