// Models (admin, T10.11): vertical-tab layout splitting Providers, Catalog, Defaults, and Usage & budgets.
// All data types come strictly from schema.d.ts (zero casts).

import { useCallback, useEffect, useState } from "react";

import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import { PageShell } from "../../shared/ui/PageShell";
import { Skeleton } from "../../shared/ui/Skeleton";
import { CatalogTab } from "./CatalogTab";
import { DefaultsTab } from "./DefaultsTab";
import { ProvidersTab } from "./ProvidersTab";
import type { LlmConfig } from "./types";
import { UsageBudgetsTab } from "./UsageBudgetsTab";

type TabId = "providers" | "catalog" | "defaults" | "usage";

const TABS: readonly { id: TabId; label: string }[] = [
  { id: "providers", label: "Providers" },
  { id: "catalog", label: "Catalog" },
  { id: "defaults", label: "Defaults" },
  { id: "usage", label: "Usage & budgets" },
];

function defaultProviderId(cfg: LlmConfig): string {
  const ready = cfg.providers.find((p) => p.catalog_status === "ready");
  if (ready) return ready.id;
  const keyed = cfg.providers.find((p) => p.key_name && cfg.keys.some((k) => k.name === p.key_name && k.set));
  if (keyed) return keyed.id;
  return cfg.providers[0]?.id ?? "";
}

export default function Models() {
  const [cfg, setCfg] = useState<LlmConfig | null>(null);
  const [tab, setTab] = useState<TabId>("providers");
  const [activeProvider, setActiveProvider] = useState("");
  const [error, setError] = useState("");

  const load = useCallback((): void => {
    void client.GET("/api/llm/config").then(({ data, error: e }) => {
      if (e) { setError(problemText(e)); return; }
      if (!data) return;
      setCfg(data);
      setActiveProvider((prev) => prev || defaultProviderId(data));
    }).catch((e: unknown) => setError(problemText(e, "Could not load model configuration.")));
  }, []);
  useEffect(load, [load]);

  if (!cfg && error) {
    return (
      <PageShell title="Models">
        <p className="s13 status-error" role="alert">{error}</p>
      </PageShell>
    );
  }
  if (!cfg) {
    return (
      <PageShell title="Models">
        <Skeleton lines={5} label="Loading models…" />
      </PageShell>
    );
  }

  const approved = cfg.models.filter((m) => m.approved);

  return (
    <PageShell
      title="Models"
      subtitle="Models are fetched live from each provider after you add its API key or server URL."
    >
      {error && <p className="s13 status-error" role="alert">{error}</p>}
      <div className="vtabs-grid">
        <div className="vtabs" role="tablist" aria-label="Models sections" aria-orientation="vertical">
          {TABS.map((t) => (
            <button
              key={t.id}
              id={`models-tab-${t.id}`}
              type="button"
              role="tab"
              aria-selected={tab === t.id}
              aria-controls={`models-panel-${t.id}`}
              onClick={() => setTab(t.id)}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div className="min-0" role="tabpanel" id={`models-panel-${tab}`} aria-labelledby={`models-tab-${tab}`}>
          {tab === "providers" && (
            <ProvidersTab
              cfg={cfg}
              activeProvider={activeProvider}
              onChanged={load}
              onSelectProvider={setActiveProvider}
              setError={setError}
            />
          )}
          {tab === "catalog" && (
            <CatalogTab
              cfg={cfg}
              provider={activeProvider}
              onSelectProvider={setActiveProvider}
              onChanged={load}
              setError={setError}
            />
          )}
          {tab === "defaults" && (
            <DefaultsTab cfg={cfg} approved={approved} onChanged={load} setError={setError} />
          )}
          {tab === "usage" && (
            <UsageBudgetsTab cfg={cfg} onChanged={load} setError={setError} />
          )}
        </div>
      </div>
    </PageShell>
  );
}
