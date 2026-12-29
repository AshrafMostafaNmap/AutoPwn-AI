// Approved models + live provider catalog discovery with clean AbortController & timer cleanup on unmount.

import { useEffect, useRef, useState } from "react";

import { invalidateLlmAvailCache } from "../../shared/api/cache";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import { Button } from "../../shared/ui/Button";
import { Dropdown } from "../../shared/ui/Dropdown";
import { Spinner } from "../../shared/ui/Spinner";
import type { CatalogModel, CatalogStatus, LlmConfig } from "./types";

export function CatalogTab({
  cfg,
  provider,
  onSelectProvider,
  onChanged,
  setError,
}: {
  cfg: LlmConfig;
  provider: string;
  onSelectProvider: (id: string) => void;
  onChanged: () => void;
  setError: (s: string) => void;
}) {
  const [catalog, setCatalog] = useState<CatalogStatus | null>(null);
  const [filterState, setFilterState] = useState<{ provider: string; text: string }>({ provider: "", text: "" });
  const filter = filterState.provider === provider ? filterState.text : "";
  const setFilter = (text: string): void => setFilterState({ provider, text });
  const [toolsOnly, setToolsOnly] = useState(false);
  const [freeOnly, setFreeOnly] = useState(false);
  const [visionOnly, setVisionOnly] = useState(false);
  const [customModel, setCustomModel] = useState("");
  const [testing, setTesting] = useState<Record<string, string>>({});

  const aliveRef = useRef(true);
  const testTimersRef = useRef<Set<number>>(new Set());
  const testControllersRef = useRef<Set<AbortController>>(new Set());

  useEffect(() => {
    aliveRef.current = true;
    const timers = testTimersRef.current;
    const controllers = testControllersRef.current;
    return () => {
      aliveRef.current = false;
      for (const timerId of timers) window.clearTimeout(timerId);
      timers.clear();
      for (const controller of controllers) controller.abort();
      controllers.clear();
    };
  }, []);

  const selectedProvider = cfg.providers.find((p) => p.id === provider);
  const keySet = selectedProvider?.key_name
    ? cfg.keys.some((k) => k.name === selectedProvider.key_name && k.set)
    : false;
  const providerReady = !!selectedProvider
    && (!selectedProvider.needs_key || keySet)
    && (!selectedProvider.needs_api_base || !!selectedProvider.api_base);

  useEffect(() => {
    if (!provider) return;
    let alive = true;
    let timer: number | null = null;
    const controller = new AbortController();
    const fetchOnce = (): void => {
      void client.GET("/api/llm/catalog", {
        params: { query: { provider } },
        signal: controller.signal,
      }).then(({ data }) => {
        if (!alive || !data) return;
        setCatalog(data);
        if (data.status === "pending") {
          timer = window.setTimeout(fetchOnce, 1200);
        }
      }).catch(() => undefined);
    };
    fetchOnce();
    return () => {
      alive = false;
      controller.abort();
      if (timer !== null) window.clearTimeout(timer);
    };
  }, [provider, cfg.providers]);

  const approve = (id: string, approved: boolean): void => {
    void client.PUT("/api/llm/models/{model_id}", { params: { path: { model_id: id } }, body: { approved } })
      .then(({ error: e }) => {
        if (e) setError(problemText(e));
        else { invalidateLlmAvailCache(); onChanged(); }
      });
  };

  const setVision = (id: string, vision: boolean): void => {
    void client.PUT("/api/llm/models/{model_id}", { params: { path: { model_id: id } }, body: { vision } })
      .then(({ error: e }) => {
        if (e) setError(problemText(e));
        else { invalidateLlmAvailCache(); onChanged(); }
      });
  };

  const remove = (id: string): void => {
    void client.DELETE("/api/llm/models/{model_id}", { params: { path: { model_id: id } } })
      .then(({ error: e }) => {
        if (e) setError(problemText(e));
        else { invalidateLlmAvailCache(); onChanged(); }
      });
  };

  const add = (m: CatalogModel): void => {
    setError("");
    void client.PUT("/api/llm/models/{model_id}", {
      params: { path: { model_id: m.id } },
      body: {
        approved: true,
        api_base: selectedProvider?.api_base || undefined,
        tools: m.tools ?? undefined,
        vision: m.vision ?? undefined,
        context: m.context ?? undefined,
        price_in: m.price_in ?? undefined,
        price_out: m.price_out ?? undefined,
      },
    }).then(({ error: e }) => {
      if (e) setError(problemText(e));
      else { invalidateLlmAvailCache(); onChanged(); }
    });
  };

  const addCustom = (): void => {
    const raw = customModel.trim();
    if (!raw || !provider) return;
    const prefix = `${provider}/`;
    const fullId = raw.startsWith(prefix) ? raw : `${prefix}${raw}`;
    add({ id: fullId, tools: null, vision: null, context: null, price_in: null, price_out: null });
    setCustomModel("");
  };

  const schedulePoll = (id: string, triesLeft: number): void => {
    if (!aliveRef.current) return;
    const timerId = window.setTimeout(() => {
      testTimersRef.current.delete(timerId);
      pollTest(id, triesLeft);
    }, 1200);
    testTimersRef.current.add(timerId);
  };

  const pollTest = (id: string, triesLeft: number): void => {
    if (!aliveRef.current) return;
    const controller = new AbortController();
    testControllersRef.current.add(controller);
    void client.GET("/api/llm/test/{model_id}", {
      params: { path: { model_id: id } },
      signal: controller.signal,
    }).then(({ data }) => {
      if (!aliveRef.current || controller.signal.aborted) return;
      if (data && typeof data.ok === "boolean") {
        setTesting((t) => ({ ...t, [id]: data.ok ? `ok · ${data.ms ?? 0}ms` : `error: ${data.error ?? "failed"}` }));
        return;
      }
      if (triesLeft > 1) {
        schedulePoll(id, triesLeft - 1);
      } else {
        setTesting((t) => ({ ...t, [id]: "pending (agent busy)" }));
      }
    }).catch(() => undefined).finally(() => {
      testControllersRef.current.delete(controller);
    });
  };

  const test = (id: string): void => {
    setTesting((t) => ({ ...t, [id]: "testing…" }));
    void client.POST("/api/llm/test", { body: { model_id: id } }).then(({ error: e }) => {
      if (!aliveRef.current) return;
      if (e) { setTesting((t) => ({ ...t, [id]: problemText(e) })); return; }
      schedulePoll(id, 12);
    }).catch(() => undefined);
  };

  const configured = new Set(cfg.models.map((m) => m.id));
  const needle = filter.trim().toLowerCase();
  const discovered = (catalog?.models ?? []).filter((m) => {
    if (needle && !m.id.toLowerCase().includes(needle)) return false;
    if (toolsOnly && m.tools !== true) return false;
    if (freeOnly && !(m.price_in === 0 && m.price_out === 0)) return false;
    if (visionOnly && m.vision !== true) return false;
    return true;
  });

  const providerOptions = cfg.providers.map((p) => [p.id, p.label] as const);

  return (
    <section className="stack-md">
      <div className="stack-sm">
        <h2 className="sb h2-sm">Approved models</h2>
        <p className="t3 s13">Operators can pick only the models you approve here.</p>
        {cfg.models.length === 0 && (
          <p className="s13 t3">No models configured yet. Add a provider key in Providers and pick from its live model list below.</p>
        )}
        {cfg.models.map((m) => {
          const testMsg = testing[m.id];
          const isBad = !!testMsg && testMsg.startsWith("error");
          const isOk = !!testMsg && testMsg.startsWith("ok");
          const msgClass = isBad ? "status-error" : isOk ? "status-ok" : "status-muted";
          return (
            <div key={m.id} className="tr tr-models">
              <span className="min-0">
                <span className="b el mono blk">{m.id}</span>
                <span className="s13 t3">
                  {m.provider}
                  {m.context ? ` · ${(m.context / 1000).toFixed(0)}k ctx` : ""}
                  {m.tools ? " · tools" : ""}
                  {m.vision === true ? " · vision" : ""}
                  {m.price_in != null ? ` · $${m.price_in}/$${m.price_out} per 1M` : ""}
                </span>
                {testMsg && <span className={`s12 el blk mt-1 ${msgClass}`}>{testMsg}</span>}
              </span>
              <span className="row gap-1-5">
                <button
                  type="button"
                  className={`tab${m.vision ? " on" : ""}`}
                  aria-pressed={!!m.vision}
                  aria-label={`Toggle vision for ${m.id}`}
                  onClick={() => setVision(m.id, !m.vision)}
                >
                  Vision
                </button>
                <Button onClick={() => test(m.id)}>Test</Button>
              </span>
              <span className="row gap-1-5">
                <button
                  type="button"
                  className={`sw${m.approved ? " on" : ""}`}
                  role="switch"
                  aria-checked={m.approved}
                  aria-label={`${m.approved ? "Unapprove" : "Approve"} ${m.id}`}
                  onClick={() => approve(m.id, !m.approved)}
                />
                <Button variant="g" onClick={() => remove(m.id)}>Remove</Button>
              </span>
            </div>
          );
        })}
      </div>

      <div className="card col p-card-panel gap-2-5">
        <div className="row wrap gap-2">
          <span className="sb s13">Live catalog · {selectedProvider?.label ?? "None"}</span>
          <span className="sp" />
          {providerOptions.length > 1 && (
            <div className="w-180">
              <Dropdown
                ariaLabel="Catalog provider"
                value={provider}
                options={providerOptions}
                onChange={onSelectProvider}
              />
            </div>
          )}
          <div className="row gap-1">
            <button type="button" className={`tab${toolsOnly ? " on" : ""}`} aria-pressed={toolsOnly}
              onClick={() => setToolsOnly((v) => !v)}>Tools</button>
            <button type="button" className={`tab${visionOnly ? " on" : ""}`} aria-pressed={visionOnly}
              onClick={() => setVisionOnly((v) => !v)}>Vision</button>
            <button type="button" className={`tab${freeOnly ? " on" : ""}`} aria-pressed={freeOnly}
              onClick={() => setFreeOnly((v) => !v)}>Free</button>
          </div>
          <input
            className="in w-220"
            aria-label="Filter provider models"
            placeholder="Filter models…"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        </div>

        {!providerReady ? (
          <p className="s13 t3">
            {selectedProvider?.needs_key && !keySet
              ? `Set an API key for ${selectedProvider.label} above to load its available models.`
              : `Enter an API base URL for ${selectedProvider?.label ?? "this provider"} above and click Fetch models.`}
          </p>
        ) : catalog?.status === "pending" ? (
          <Spinner>Fetching live models from {selectedProvider?.label}…</Spinner>
        ) : catalog?.status === "error" ? (
          <p className="s13 status-error" role="alert">
            Could not load models from {selectedProvider?.label}: {catalog.error}
          </p>
        ) : discovered.length === 0 ? (
          <p className="s13 t3">
            {catalog?.models.length
              ? "No models match your filter."
              : `Click Fetch models on ${selectedProvider?.label} above to load its live model list.`}
          </p>
        ) : (
          <div className="scroll col max-h-280 gap-1">
            {discovered.map((m) => {
              const isAdded = configured.has(m.id);
              return (
                <div key={m.id} className="row gap-2 px-2-y-1 bb-line">
                  <span className="mono s13 el sp">{m.id}</span>
                  {m.context && <span className="s12 t3 num">{Math.round(m.context / 1000)}k ctx</span>}
                  {m.tools && <span className="chip">tools</span>}
                  {m.vision === true && <span className="chip">vision</span>}
                  {m.price_in != null && (
                    <span className="s12 t3 num">{m.price_in === 0 && m.price_out === 0 ? "free" : `$${m.price_in}/$${m.price_out}`}</span>
                  )}
                  {isAdded ? <span className="chip ac">Added</span> : <Button onClick={() => add(m)}>Add</Button>}
                </div>
              );
            })}
          </div>
        )}

        {providerReady && (
          <div className="row wrap gap-2 pt-1 bt-line">
            <input
              className="in mono sp min-w-220"
              aria-label="Custom model ID"
              placeholder={`Or add a model ID directly (e.g. ${provider}/model-name)`}
              value={customModel}
              onChange={(e) => setCustomModel(e.target.value)}
            />
            <Button disabled={!customModel.trim()} onClick={addCustom}>Add custom</Button>
          </div>
        )}
      </div>
    </section>
  );
}
