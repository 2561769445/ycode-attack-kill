"use client";

import { useCallback, useEffect, useState } from "react";

import { RadarIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";

type PlatformCfg = { enabled: boolean; email?: string; key: string };
type CyberCfg = {
  fofa: PlatformCfg;
  hunter: PlatformCfg;
  quake: PlatformCfg;
  zoomeye: PlatformCfg;
};

const DEFAULT_CFG: CyberCfg = {
  fofa: { enabled: false, email: "", key: "" },
  hunter: { enabled: false, email: "", key: "" },
  quake: { enabled: false, email: "", key: "" },
  zoomeye: { enabled: false, email: "", key: "" },
};

export function CyberspaceCard() {
  const [cfg, setCfg] = useState<CyberCfg>(DEFAULT_CFG);
  const [loaded, setLoaded] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setError("");
    try {
      const settings = await api.settings();
      const raw = (settings as unknown as Record<string, unknown>).cyberspace_config;
      if (typeof raw === "string" && raw) {
        const parsed = JSON.parse(raw) as Partial<CyberCfg>;
        setCfg({
          fofa: { ...DEFAULT_CFG.fofa, ...parsed.fofa },
          hunter: { ...DEFAULT_CFG.hunter, ...parsed.hunter },
          quake: { ...DEFAULT_CFG.quake, ...parsed.quake },
          zoomeye: { ...DEFAULT_CFG.zoomeye, ...parsed.zoomeye },
        });
      }
      setLoaded(true);
    } catch (e) {
      setError(`读取失败：${(e as Error).message}`);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const save = async (event: React.FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setError("");
    try {
      await api.setSettings({ cyberspace_config: JSON.stringify(cfg) });
      toast.success("测绘平台配置已保存，cyberspace_recon 工具即时生效");
    } catch (e) {
      setError(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  };

  const upd = (p: keyof CyberCfg, patch: Partial<PlatformCfg>) =>
    setCfg((c) => ({ ...c, [p]: { ...c[p], ...patch } }));

  const platforms: { key: keyof CyberCfg; label: string; hint: string; needsEmail?: boolean; placeholder: string }[] = [
    { key: "fofa", label: "FOFA", hint: "fofa.info 个人资料 → API：账号邮箱 + API Key", needsEmail: true, placeholder: "FOFA 的 API Key" },
    { key: "hunter", label: "鹰图 Hunter", hint: "hunter.qianxin.com 开放 API 的 api-key", placeholder: "Hunter 开放 API 的 api-key" },
    { key: "quake", label: "360 Quake", hint: "quake.360.net 个人中心的 API Token", placeholder: "Quake 的 360 Token" },
    { key: "zoomeye", label: "ZoomEye", hint: "api.zoomeye.hk 的 API-KEY", placeholder: "ZoomEye 的 API-KEY" },
  ];

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <RadarIcon className="size-4" />
          测绘平台
        </CardTitle>
        <CardDescription>
          配置网络空间测绘平台的凭据并开启后，agent 的 cyberspace_recon 工具即可在授权任务里查询资产 / 子域 / 指纹。
          未开启的平台查询会被拒绝。保存后即时生效，无需重启。
        </CardDescription>
      </CardHeader>
      <form onSubmit={save}>
        <CardContent>
          <FieldGroup>
            {platforms.map((p) => (
              <div key={p.key} className="rounded-md border p-3">
                <Field orientation="horizontal">
                  <FieldLabel htmlFor={`cyber-${p.key}-enabled`}>{p.label}</FieldLabel>
                  <Switch
                    id={`cyber-${p.key}-enabled`}
                    checked={cfg[p.key].enabled}
                    onCheckedChange={(v) => upd(p.key, { enabled: v })}
                    disabled={!loaded || saving}
                  />
                </Field>
                {p.needsEmail ? (
                  <Field className="mt-2">
                    <FieldLabel htmlFor={`cyber-${p.key}-email`}>Email</FieldLabel>
                    <Input
                      id={`cyber-${p.key}-email`}
                      autoComplete="off"
                      value={cfg[p.key].email ?? ""}
                      disabled={!loaded || saving}
                      onChange={(e) => upd(p.key, { email: e.target.value })}
                      placeholder="FOFA 账号邮箱"
                    />
                  </Field>
                ) : null}
                <Field className="mt-2">
                  <FieldLabel htmlFor={`cyber-${p.key}-key`}>API Key</FieldLabel>
                  <Input
                    id={`cyber-${p.key}-key`}
                    autoComplete="off"
                    value={cfg[p.key].key}
                    disabled={!loaded || saving}
                    onChange={(e) => upd(p.key, { key: e.target.value })}
                    placeholder={p.placeholder}
                  />
                  <FieldDescription>{p.hint}</FieldDescription>
                </Field>
              </div>
            ))}
            {error ? (
              <p role="alert" className="text-destructive text-sm">
                {error}
              </p>
            ) : null}
          </FieldGroup>
        </CardContent>
        <CardFooter className="mt-4 gap-2">
          <Button type="submit" disabled={!loaded || saving}>
            {saving ? "保存中…" : "保存测绘平台配置"}
          </Button>
          {!loaded && error ? (
            <Button type="button" variant="outline" onClick={load}>
              重新加载
            </Button>
          ) : null}
        </CardFooter>
      </form>
    </Card>
  );
}
