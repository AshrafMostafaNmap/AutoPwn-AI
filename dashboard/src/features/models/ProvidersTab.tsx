// Providers & API keys tab inside Models (keys are masked; never returned by the API).

import { useState } from "react";

import { invalidateLlmAvailCache } from "../../shared/api/cache";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import { Button } from "../../shared/ui/Button";
import type { LlmConfig, LlmKey, LlmProvider } from "./types";

export function ProvidersTab({
  cfg,
  activeProvider,
  onChanged,
  onSelectProvider,
  setError,
}: {
  cfg: LlmConfig;
  activeProvider: string;
  onChanged: () => void;
  onSelectProvider: (id: string) => void;
  setError: (s: string) => void;
}) {
  const [editKey, setEditKey] = useState<string | null>(null);
  const [keyVal, setKeyVal] = useState("");
  const [bases, setBases] = useState<Record<string, string>>({});

  const keyFor = (name: string): LlmKey | undefined => cfg.keys.find((k) => k.name === name);
  const baseFor = (p: LlmProvider): string => bases[p.id] ?? p.api_base;

  const saveKey = (p: LlmProvider): void => {
    setError("");
    void client.PUT("/api/llm/keys/{name}", { params: { path: { name: p.key_name } }, body: { value: keyVal.trim() } })
      .then(({ error: e }) => {
        if (e) { setError(problemText(e)); return; }
        invalidateLlmAvailCache();
        setEditKey(null);
        setKeyVal("");
        onSelectProvider(p.id);
        onChanged();
      });
  };

  const removeKey = (name: string): void => {
    setError("");
    void client.DELETE("/api/llm/keys/{name}", { params: { path: { name } } })
      .then(({ error: e }) => {
        if (e) setError(problemText(e));
        else { invalidateLlmAvailCache(); onChanged(); }
      });
  };

  const fetchModels = (p: LlmProvider): void => {
    setError("");
    const apiBase = baseFor(p).trim();
    void client.POST("/api/llm/catalog/refresh", {
      body: { provider: p.id, api_base: apiBase || undefined },
    }).then(({ error: e }) => {
      if (e) { setError(problemText(e)); return; }
      invalidateLlmAvailCache();
      onSelectProvider(p.id);
      onChanged();
    });
  };

  return (
    <section className="stack-sm">
      <div className="row wrap gap-2">
        <h2 className="sb h2-sm">Providers</h2>
        <span className="s12 t3">Select a provider to browse its live catalog</span>
      </div>
      {cfg.providers.map((p) => {
        const k = p.key_name ? keyFor(p.key_name) : undefined;
        const canFetch = (!p.needs_key || !!k?.set) && (!p.needs_api_base || !!baseFor(p).trim());
        const showBaseInput = p.needs_api_base || p.id === "ollama_chat";
        const focused = p.id === activeProvider;
        return (
          <div key={p.id} className={`tr tr-providers${focused ? " on" : ""}`}>
            <button type="button" className="col gap-1 text-left"
              aria-pressed={focused} onClick={() => onSelectProvider(p.id)}>
              <span className="b">{p.label}</span>
              {p.note && <span className="s12 t3">{p.note}</span>}
            </button>
            <span className="col gap-1-5 min-0">
              <button type="button" className="row wrap gap-2 text-left"
                onClick={() => onSelectProvider(p.id)}>
                <span className="mono t3 s13 el">
                  {!p.needs_key ? "no key required" : k?.set ? `key set · ${k.hint}` : "no key"}
                </span>
                {p.catalog_status === "ready" && (
                  <span className="chip ac mono">{p.catalog_count} models</span>
                )}
                {p.catalog_status === "pending" && (
                  <span className="chip warn">fetching…</span>
                )}
                {p.catalog_status === "error" && (
                  <span className="chip bad" title={p.catalog_error}>fetch error</span>
                )}
              </button>
              {showBaseInput && (
                <input
                  className="in mono max-w-320"
                  aria-label={`${p.label} API base`}
                  placeholder={p.id === "ollama_chat" ? "http://ollama:11434" : "https://your-server/v1"}
                  value={baseFor(p)}
                  onChange={(e) => setBases((prev) => ({ ...prev, [p.id]: e.target.value }))}
                />
              )}
            </span>
            <span className="row wrap gap-1-5 row-right">
              {p.key_name && (editKey === p.id ? (
                <>
                  <input
                    className="in mono w-200"
                    type="password"
                    placeholder="Paste API key"
                    aria-label={`${p.label} API key`}
                    value={keyVal}
                    onChange={(e) => setKeyVal(e.target.value)}
                  />
                  <Button variant="p" disabled={keyVal.trim().length < 8} onClick={() => saveKey(p)}>Save</Button>
                  <Button variant="g" onClick={() => { setEditKey(null); setKeyVal(""); }}>Cancel</Button>
                </>
              ) : (
                <>
                  <Button onClick={() => { setEditKey(p.id); setKeyVal(""); }}>
                    {k?.set ? "Replace key" : p.needs_key ? "Set key" : "Set key (opt.)"}
                  </Button>
                  {k?.set && <Button variant="g" onClick={() => removeKey(p.key_name)}>Remove</Button>}
                </>
              ))}
              {canFetch && (
                <Button onClick={() => fetchModels(p)}>
                  {p.catalog_status === "ready" ? "Refresh" : "Fetch models"}
                </Button>
              )}
            </span>
          </div>
        );
      })}
    </section>
  );
}
