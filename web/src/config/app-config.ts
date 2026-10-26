import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "月落",
  version: packageJson.version,
  copyright: `© ${currentYear}, 月落.`,
  meta: {
    title: "月落 — 自主渗透测试控制台",
    description: "LLM 驱动的自主渗透测试系统控制台（月落 · 内网纵深增强版）",
  },
};
