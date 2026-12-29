import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { client } from "../../shared/api/client";
import { createStore } from "./session-store";
import { Composer } from "./view";

const SKILLS = [
  {
    slug: "web-recon", scope: "builtin", title: "Web Recon",
    description: "Structured web discovery", modes: ["plan", "execute"], services: ["http"], editable: false,
  },
  {
    slug: "idor-audit", scope: "builtin", title: "IDOR Audit",
    description: "Compare auth contexts safely", modes: ["plan", "execute", "validate"], services: ["http"], editable: false,
  },
  {
    slug: "web-recon", scope: "personal", title: "My Web Recon",
    description: "Personal recon checklist", modes: ["plan", "execute"], services: ["http"], editable: true,
  },
];

const TOOLS = [
  {
    name: "nmap", klass: "touch", category: "Recon & Network",
    description: "Port and service scan", modes: ["execute"], scoped: true, requires_approval: false,
  },
  {
    name: "browser_navigate", klass: "touch", category: "Browser & DevTools",
    description: "Open in-scope URL in isolated browser", modes: ["execute"], scoped: true, requires_approval: false,
  },
];

describe("Chat Composer slash-skill & @-tool autocomplete (T13.5.4)", () => {
  it("opens on leading / (case-insensitive), filters, inserts /slug on Enter, and ignores mid-sentence /", async () => {
    const getSpy = vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/skills") return { data: SKILLS };
      if (path === "/api/agent/tools") return { data: TOOLS };
      if (path === "/api/labs/{lab_id}") return { data: { hosts: { dvwa: "172.30.66.10" }, scope: { in_scope: ["172.30.66.0/24"] } } };
      return { data: undefined };
    }) as never);
    const onSend = vi.fn();

    try {
      const store = createStore("s-slash");
      render(<Composer store={store} canChat labId="lab-1" onSend={onSend} onStop={() => {}} onResume={() => {}} />);

      const input = screen.getByLabelText("Message the agent") as HTMLTextAreaElement;

      // Typing / opens the listbox with deduplicated highest-precedence skills
      fireEvent.change(input, { target: { value: "/" } });
      await waitFor(() => expect(screen.getByRole("listbox", { name: "Skills" })).toBeTruthy());
      expect(screen.getByText("/idor-audit")).toBeTruthy();
      expect(screen.getByText("My Web Recon")).toBeTruthy();

      // Case-insensitive filtering by /ID narrows to idor-audit
      fireEvent.change(input, { target: { value: "/ID" } });
      expect(screen.getByText("/idor-audit")).toBeTruthy();
      expect(screen.queryByText("/web-recon")).toBeNull();

      // Pressing Enter selects the skill instead of submitting the form
      fireEvent.keyDown(input, { key: "Enter" });
      expect(input.value).toBe("/idor-audit ");
      expect(onSend).not.toHaveBeenCalled();

      // Mid-sentence path NEVER opens the slash picker
      fireEvent.change(input, { target: { value: "check /admin/login" } });
      expect(screen.queryByRole("listbox", { name: "Skills" })).toBeNull();

      // Typing @ anywhere in the sentence opens Tools & Lab Targets picker
      fireEvent.change(input, { target: { value: "scan with @nm" } });
      await waitFor(() => expect(screen.getByRole("listbox", { name: "Tools and targets" })).toBeTruthy());
      expect(screen.getByText("@nmap")).toBeTruthy();
      expect(screen.queryByText("@browser_navigate")).toBeNull();

      // Enter inserts @nmap cleanly in place without clobbering prefix text
      fireEvent.keyDown(input, { key: "Enter" });
      expect(input.value).toBe("scan with @nmap ");
      expect(onSend).not.toHaveBeenCalled();

      // Lab host targets appear under @ as well
      fireEvent.change(input, { target: { value: "check @dv" } });
      await waitFor(() => expect(screen.getByText("@dvwa")).toBeTruthy());
      fireEvent.keyDown(input, { key: "Enter" });
      expect(input.value).toBe("check @172.30.66.10 ");

      // Clicking the / footer button prepends a skill cleanly even with existing text
      fireEvent.click(screen.getByRole("button", { name: "Insert skill" }));
      await waitFor(() => expect(screen.getByRole("listbox", { name: "Skills" })).toBeTruthy());
      fireEvent.mouseDown(screen.getByRole("option", { name: /web-recon/ }));
      expect(input.value).toBe("/web-recon check @172.30.66.10 ");
    } finally {
      getSpy.mockRestore();
    }
  });

  it("handles Shift+Enter newline, Esc dismissing picker before stopping running turn, and long-draft character counter", async () => {
    const getSpy = vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/skills") return { data: SKILLS };
      if (path === "/api/agent/tools") return { data: TOOLS };
      if (path === "/api/labs/{lab_id}") return { data: { hosts: {}, scope: { in_scope: [] } } };
      return { data: undefined };
    }) as never);
    const onSend = vi.fn();
    const onStop = vi.fn();

    try {
      const store = createStore("s-ergo");
      store.set({ ...store.get(), status: "running" });
      render(<Composer store={store} canChat labId="lab-1" onSend={onSend} onStop={onStop} onResume={() => {}} />);

      const input = screen.getByLabelText("Message the agent") as HTMLTextAreaElement;
      expect(screen.getByText("Agent running · Esc to stop")).toBeTruthy();

      // Esc dismisses open slash picker WITHOUT stopping the running turn.
      fireEvent.change(input, { target: { value: "/" } });
      await waitFor(() => expect(screen.getByRole("listbox", { name: "Skills" })).toBeTruthy());
      fireEvent.keyDown(input, { key: "Escape" });
      expect(screen.queryByRole("listbox", { name: "Skills" })).toBeNull();
      expect(onStop).not.toHaveBeenCalled();

      // Next Esc with no menu open stops the running turn.
      fireEvent.keyDown(input, { key: "Escape" });
      expect(onStop).toHaveBeenCalledTimes(1);

      // Shift+Enter never sends.
      fireEvent.change(input, { target: { value: "line one" } });
      fireEvent.keyDown(input, { key: "Enter", shiftKey: true });
      expect(onSend).not.toHaveBeenCalled();

      // Long draft displays formatted character counter.
      fireEvent.change(input, { target: { value: "a".repeat(2100) } });
      expect(screen.getByText("2,100 chars")).toBeTruthy();
    } finally {
      getSpy.mockRestore();
    }
  });
});
