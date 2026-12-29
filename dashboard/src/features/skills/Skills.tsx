// Pluggable Markdown Skills library & editor (Visibility terminology, Dropdown, ConfirmDialog delete,
// and invalidateSkillsCache() after mutations).

import { useCallback, useEffect, useRef, useState } from "react";

import { useAuth } from "../../app/AuthProvider";
import { isStaff } from "../../app/nav";
import { invalidateSkillsCache } from "../../shared/api/cache";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { Button } from "../../shared/ui/Button";
import { ConfirmDialog } from "../../shared/ui/ConfirmDialog";
import { Dropdown } from "../../shared/ui/Dropdown";
import { PageShell } from "../../shared/ui/PageShell";

type SkillSummary = components["schemas"]["SkillSummary"];
type SkillDetail = components["schemas"]["SkillDetail"];
type VisibilityFilter = "all" | "builtin" | "shared" | "personal";

const TEMPLATE = `---
title: My Custom Skill
description: Concise methodology invoked with /my-skill in chat.
modes: [plan, execute]
services: [http, https]
---
# My Custom Skill

1. List scope and assets first using \`list_assets\`.
2. Inspect targets within the approved plan contract.
`;

export default function Skills() {
  const { me } = useAuth();
  const canManageShared = !!me && isStaff(me.role);
  const canEdit = !!me && me.role !== "viewer";

  const [items, setItems] = useState<SkillSummary[]>([]);
  const [filter, setFilter] = useState<VisibilityFilter>("all");
  const [selected, setSelected] = useState<SkillDetail | null>(null);
  const [creating, setCreating] = useState(false);
  const [slug, setSlug] = useState("");
  const [visibility, setVisibility] = useState<"personal" | "shared">("personal");
  const [markdown, setMarkdown] = useState(TEMPLATE);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const uploadInput = useRef<HTMLInputElement>(null);

  const load = useCallback(async (): Promise<void> => {
    const { data, error: apiErr } = await client.GET("/api/skills");
    if (apiErr) setError(problemText(apiErr));
    else if (data) setItems(data);
  }, []);

  useEffect(() => {
    let alive = true;
    void client.GET("/api/skills").then(({ data, error: apiErr }) => {
      if (!alive) return;
      if (apiErr) setError(problemText(apiErr));
      else if (data) setItems(data);
    });
    return () => { alive = false; };
  }, []);

  const openSkill = async (s: SkillSummary): Promise<void> => {
    setCreating(false);
    setError("");
    setNotice("");
    const { data, error: apiErr } = await client.GET("/api/skills/{scope}/{slug}", {
      params: { path: { scope: s.scope, slug: s.slug } },
    });
    if (apiErr) { setError(problemText(apiErr)); return; }
    if (data) {
      setSelected(data);
      setSlug(data.slug);
      setVisibility(data.scope === "shared" ? "shared" : "personal");
      setMarkdown(data.raw);
    }
  };

  const startNew = (): void => {
    setSelected(null);
    setCreating(true);
    setSlug("");
    setVisibility(canManageShared && filter === "shared" ? "shared" : "personal");
    setMarkdown(TEMPLATE);
    setError("");
    setNotice("");
  };

  const save = async (): Promise<void> => {
    const cleanSlug = slug.trim().toLowerCase();
    if (!cleanSlug) { setError("Enter a lowercase slug (e.g. api-fuzzing)."); return; }
    setBusy(true);
    setError("");
    setNotice("");
    const targetVisibility = selected ? selected.scope : visibility;
    const { data, error: apiErr } = await client.PUT("/api/skills/{scope}/{slug}", {
      params: { path: { scope: targetVisibility, slug: cleanSlug } },
      body: { markdown },
    });
    setBusy(false);
    if (apiErr || !data) {
      setError(apiErr ? problemText(apiErr) : "Could not save skill.");
      return;
    }
    invalidateSkillsCache();
    setSelected(data);
    setCreating(false);
    setNotice(`Saved /${data.slug} (${data.scope}). Type /${data.slug} in Chat to use it.`);
    void load();
  };

  const remove = async (): Promise<void> => {
    if (!selected || !selected.editable) return;
    setBusy(true);
    setError("");
    const { error: apiErr } = await client.DELETE("/api/skills/{scope}/{slug}", {
      params: { path: { scope: selected.scope, slug: selected.slug } },
    });
    setBusy(false);
    setConfirmDelete(false);
    if (apiErr) {
      setError(problemText(apiErr));
      return;
    }
    invalidateSkillsCache();
    setNotice(`Deleted /${selected.slug}.`);
    setSelected(null);
    void load();
  };

  const onUpload = async (file: File | undefined): Promise<void> => {
    if (!file) return;
    setBusy(true);
    setError("");
    setNotice("");
    const uploadVisibility = canManageShared && filter === "shared" ? "shared" : "personal";
    const form = new FormData();
    form.append("file", file);
    const { data, error: apiErr } = await client.POST("/api/skills/{scope}/upload", {
      params: { path: { scope: uploadVisibility } },
      body: { file: "" },
      bodySerializer: () => form,
    });
    setBusy(false);
    if (uploadInput.current) uploadInput.current.value = "";
    if (apiErr || !data) {
      setError(apiErr ? problemText(apiErr) : "Upload failed. Use a valid lowercase .md file under 16 KB.");
      return;
    }
    invalidateSkillsCache();
    setSelected(data);
    setCreating(false);
    setSlug(data.slug);
    setVisibility(data.scope === "shared" ? "shared" : "personal");
    setMarkdown(data.raw);
    setNotice(`Uploaded /${data.slug} (${data.scope}). Type /${data.slug} in Chat to invoke it.`);
    void load();
  };

  const visible = items.filter((s) => filter === "all" || s.scope === filter);
  const tabList: { id: VisibilityFilter; label: string }[] = [
    { id: "all", label: `All (${items.length})` },
    { id: "builtin", label: `Built-in (${items.filter((i) => i.scope === "builtin").length})` },
    { id: "shared", label: `Shared (${items.filter((i) => i.scope === "shared").length})` },
    { id: "personal", label: `Personal (${items.filter((i) => i.scope === "personal").length})` },
  ];
  const visibilityOptions = canManageShared
    ? ([["personal", "Personal"], ["shared", "Shared (team)"]] as const)
    : ([["personal", "Personal"]] as const);

  return (
    <PageShell
      title="Skills"
      subtitle="Reusable Markdown methodologies invoked in Chat with /slug. Skills guide the agent and never bypass scope or approvals."
      actions={canEdit ? (
        <>
          <input ref={uploadInput} type="file" accept=".md,text/markdown" hidden
            onChange={(e) => void onUpload(e.target.files?.[0])} />
          <Button onClick={() => uploadInput.current?.click()} disabled={busy}>Upload .md</Button>
          <Button variant="p" onClick={startNew} disabled={busy}>New skill</Button>
        </>
      ) : undefined}
    >
      {notice && <p className="s13 b status-ok" role="status">{notice}</p>}
      {error && <p className="s13 status-error" role="alert">{error}</p>}

      <div role="tablist" aria-label="Skill visibility" className="row wrap gap-1 list-tabs-bar">
        {tabList.map((t) => (
          <button key={t.id} type="button" role="tab" aria-selected={filter === t.id}
            onClick={() => setFilter(t.id)} className={`tab${filter === t.id ? " on" : ""}`}>
            {t.label}
          </button>
        ))}
      </div>

      <div className="skills-grid">
        <div className="col hl">
          {visible.length === 0 ? (
            <p className="s13 t3 list-pad">No skills in this view yet. Create or upload a .md skill to invoke it with /slug in Chat.</p>
          ) : visible.map((s) => {
            const active = selected?.slug === s.slug && selected?.scope === s.scope;
            return (
              <button key={`${s.scope}:${s.slug}`} type="button" onClick={() => void openSkill(s)}
                className={`tr col skill-item${active ? " on" : ""}`}>
                <div className="row gap-2 w-full">
                  <span className="mono s12 b">/{s.slug}</span>
                  <span className="sp" />
                  {filter === "all" && <span className="chip mono">{s.scope}</span>}
                </div>
                <span className="b el">{s.title}</span>
                <span className="s12 t3 el">{s.description}</span>
              </button>
            );
          })}
        </div>

        <div className="card stack-sm p-card-editor">
          {creating || (selected && selected.editable) ? (
            <>
              <div className="row wrap gap-2-5">
                <label className="field sp min-w-180">
                  <span className="field-lbl">Slash command slug</span>
                  <input id="skill-slug" className="in mono" placeholder="e.g. api-idor"
                    value={slug} disabled={!!selected} onChange={(e) => setSlug(e.target.value)} />
                </label>
                {creating && (
                  <div className="w-170">
                    <Dropdown
                      label="Visibility"
                      ariaLabel="Visibility"
                      value={visibility}
                      options={visibilityOptions}
                      onChange={setVisibility}
                    />
                  </div>
                )}
              </div>
              <label className="field">
                <span className="field-lbl">Markdown content (max 16 KB)</span>
                <textarea id="skill-md" className="in mono skill-textarea" rows={16} value={markdown}
                  onChange={(e) => setMarkdown(e.target.value)} />
              </label>
              <div className="row gap-2">
                <Button variant="p" onClick={() => void save()} disabled={busy}>Save skill</Button>
                {selected && <Button variant="danger" onClick={() => setConfirmDelete(true)} disabled={busy}>Delete</Button>}
              </div>
            </>
          ) : selected ? (
            <>
              <div className="row wrap gap-2-5">
                <span className="mono s13 b">/{selected.slug}</span>
                <span className="chip mono">{selected.scope} (read-only)</span>
                <span className="sp" />
                {selected.services.length > 0 && (
                  <span className="s12 t3">Services: {selected.services.join(", ")}</span>
                )}
              </div>
              <h2 className="sb h2-md">{selected.title}</h2>
              <p className="s13 t3">{selected.description}</p>
              <pre className="raw mono">{selected.body}</pre>
            </>
          ) : (
            <p className="s13 t3">Select a skill from the list to inspect its Markdown methodology, or upload/create your own.</p>
          )}
        </div>
      </div>

      <ConfirmDialog
        open={confirmDelete}
        title="Delete skill?"
        message={selected ? `Delete /${selected.slug} (${selected.scope})? This removes it from the skill picker immediately.` : ""}
        confirmLabel="Delete skill"
        danger
        busy={busy}
        onCancel={() => setConfirmDelete(false)}
        onConfirm={() => void remove()}
      />
    </PageShell>
  );
}
