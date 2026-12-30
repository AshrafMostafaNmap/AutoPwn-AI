import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { clearApiCache } from "../../shared/api/cache";
import { api, client } from "../../shared/api/client";
import { Composer } from "./Composer";
import { createStore } from "./session-store";

interface FakeXhrInstance {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: unknown;
  status: number;
  responseText: string;
  upload: { onprogress: ((e: ProgressEvent) => void) | null };
  onload: (() => void) | null;
  onerror: (() => void) | null;
  open: (method: string, url: string) => void;
  setRequestHeader: (k: string, v: string) => void;
  send: (body: unknown) => void;
}

function installFakeXhr(instances: FakeXhrInstance[]) {
  const Original = globalThis.XMLHttpRequest;
  class MockXhr implements FakeXhrInstance {
    method = "";
    url = "";
    headers: Record<string, string> = {};
    body: unknown = null;
    status = 201;
    responseText = "";
    upload: { onprogress: ((e: ProgressEvent) => void) | null } = { onprogress: null };
    onload: (() => void) | null = null;
    onerror: (() => void) | null = null;
    open(method: string, url: string) {
      this.method = method;
      this.url = url;
    }
    setRequestHeader(k: string, v: string) {
      this.headers[k] = v;
    }
    send(body: unknown) {
      this.body = body;
      instances.push(this);
    }
  }
  vi.stubGlobal("XMLHttpRequest", MockXhr);
  return () => vi.stubGlobal("XMLHttpRequest", Original);
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  clearApiCache();
});

describe("Composer multimodal image attachments", () => {
  it("uploads PNG via XHR with Bearer token & progress, previews with object URL, edits alt text, sends refs, and revokes URLs", async () => {
    const xhrs: FakeXhrInstance[] = [];
    const restoreXhr = installFakeXhr(xhrs);
    vi.spyOn(api, "token").mockReturnValue("tok-secret-123");
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/skills") return { data: [] };
      if (path === "/api/agent/tools") return { data: [] };
      if (path === "/api/llm/available") return { data: [{ id: "vision/model", context: 128000, tools: true, supports_vision: true }] };
      if (path === "/api/labs/{lab_id}") return { data: { hosts: {}, scope: { in_scope: [] } } };
      return { data: undefined };
    }) as never);
    const createUrl = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:preview-1");
    const revokeUrl = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
    const onSend = vi.fn().mockResolvedValue(true);

    try {
      const store = createStore("sess-mm");
      const { unmount } = render(
        <Composer
          store={store}
          canChat
          labId="lab-1"
          sessionId="sess-mm"
          modelId="vision/model"
          onSend={onSend}
          onStop={() => {}}
          onResume={() => {}}
        />,
      );

      const fileInput = screen.getByLabelText("Attach image files") as HTMLInputElement;
      const png = new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], "login.png", { type: "image/png" });
      fireEvent.change(fileInput, { target: { files: [png] } });

      expect(createUrl).toHaveBeenCalledWith(png);
      await waitFor(() => expect(xhrs).toHaveLength(1));
      const xhr = xhrs[0]!;
      expect(xhr.method).toBe("POST");
      expect(xhr.url).toBe("/api/agent/sessions/sess-mm/attachments");
      expect(xhr.headers.Authorization).toBe("Bearer tok-secret-123");

      // Progress event updates UI
      act(() => {
        xhr.upload.onprogress?.(new ProgressEvent("progress", { lengthComputable: true, loaded: 50, total: 100 }));
      });
      await waitFor(() => expect(screen.getByRole("progressbar", { name: /login\.png/i })).toBeTruthy());

      // Finish upload
      const sha = "a".repeat(64);
      xhr.status = 201;
      xhr.responseText = JSON.stringify({
        sha256: sha,
        mime: "image/png",
        size: png.size,
        width: 800,
        height: 600,
        name: "login.png",
      });
      act(() => {
        xhr.onload?.();
      });

      const altInput = await screen.findByLabelText("Alt text for login.png");
      fireEvent.change(altInput, { target: { value: "Login error dialog" } });

      const textarea = screen.getByLabelText("Message the agent");
      fireEvent.change(textarea, { target: { value: "Inspect this screenshot" } });
      fireEvent.click(screen.getByRole("button", { name: "Send" }));

      await waitFor(() => expect(onSend).toHaveBeenCalledWith("Inspect this screenshot", [
        {
          sha256: sha,
          mime: "image/png",
          size: png.size,
          width: 800,
          height: 600,
          name: "login.png",
          alt: "Login error dialog",
        },
      ]));

      unmount();
      expect(revokeUrl).toHaveBeenCalledWith("blob:preview-1");
    } finally {
      restoreXhr();
    }
  });

  it("rejects SVG, HTML, >5 MB, and >4 files client-side with clear errors and supports paste & drag-drop", async () => {
    const xhrs: FakeXhrInstance[] = [];
    const restoreXhr = installFakeXhr(xhrs);
    vi.spyOn(api, "token").mockReturnValue("tok");
    vi.spyOn(client, "GET").mockResolvedValue({ data: [] } as never);
    let urlCounter = 0;
    vi.spyOn(URL, "createObjectURL").mockImplementation(() => `blob:p-${++urlCounter}`);
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);

    try {
      const store = createStore("sess-val");
      const { container } = render(
        <Composer store={store} canChat sessionId="sess-val" onSend={() => {}} onStop={() => {}} onResume={() => {}} />,
      );

      const input = screen.getByLabelText("Attach image files");
      const svg = new File(["<svg/>"], "xss.svg", { type: "image/svg+xml" });
      fireEvent.change(input, { target: { files: [svg] } });
      expect(await screen.findByRole("alert")).toBeTruthy();
      expect(screen.getByRole("alert").textContent).toMatch(/PNG|JPEG|WEBP/i);
      expect(xhrs).toHaveLength(0);

      const html = new File(["<p>hi</p>"], "page.html", { type: "text/html" });
      fireEvent.change(input, { target: { files: [html] } });
      expect(screen.getByRole("alert").textContent).toMatch(/PNG|JPEG|WEBP/i);
      expect(xhrs).toHaveLength(0);

      const big = new File([new Uint8Array(5 * 1024 * 1024 + 1)], "huge.png", { type: "image/png" });
      fireEvent.change(input, { target: { files: [big] } });
      expect(screen.getByRole("alert").textContent).toMatch(/5 MB/i);
      expect(xhrs).toHaveLength(0);

      const five = Array.from({ length: 5 }, (_, i) => new File([new Uint8Array([1, 2])], `img-${i}.webp`, { type: "image/webp" }));
      fireEvent.change(input, { target: { files: five } });
      expect(screen.getByRole("alert").textContent).toMatch(/4 images/i);
      expect(xhrs).toHaveLength(4);

      // Drag and drop on dropzone when already at max 4 rejects without extra upload
      const dz = container.querySelector(".comp-dropzone")!;
      fireEvent.drop(dz, { dataTransfer: { files: [new File([new Uint8Array([1])], "extra.jpeg", { type: "image/jpeg" })] } });
      expect(xhrs).toHaveLength(4);
    } finally {
      restoreXhr();
    }
  });

  it("supports clipboard image paste and revokes object URL when removing an attachment", async () => {
    const xhrs: FakeXhrInstance[] = [];
    const restoreXhr = installFakeXhr(xhrs);
    vi.spyOn(api, "token").mockReturnValue("tok");
    vi.spyOn(client, "GET").mockResolvedValue({ data: [] } as never);
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:paste-1");
    const revokeUrl = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);

    try {
      const store = createStore("sess-paste");
      render(<Composer store={store} canChat sessionId="sess-paste" onSend={() => {}} onStop={() => {}} onResume={() => {}} />);

      const textarea = screen.getByLabelText("Message the agent");
      const pasted = new File([new Uint8Array([0xff, 0xd8, 0xff])], "clip.jpg", { type: "image/jpeg" });
      fireEvent.paste(textarea, {
        clipboardData: {
          items: [{ kind: "file", type: "image/jpeg", getAsFile: () => pasted }],
        },
      });

      await waitFor(() => expect(xhrs).toHaveLength(1));
      fireEvent.click(screen.getByRole("button", { name: "Remove clip.jpg" }));
      expect(revokeUrl).toHaveBeenCalledWith("blob:paste-1");
    } finally {
      restoreXhr();
    }
  });

  it("disables attach with aria-disabled and offers vision switch CTA when active model has supports_vision=false", async () => {
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/skills") return { data: [] };
      if (path === "/api/agent/tools") return { data: [] };
      if (path === "/api/llm/available") {
        return {
          data: [
            { id: "text/only", context: 64000, tools: true, supports_vision: false },
            { id: "vision/pro", context: 128000, tools: true, supports_vision: true },
          ],
        };
      }
      if (path === "/api/labs/{lab_id}") return { data: { hosts: {}, scope: { in_scope: [] } } };
      return { data: undefined };
    }) as never);
    const onModelChange = vi.fn();

    const store = createStore("sess-novis");
    render(
      <Composer
        store={store}
        canChat
        labId="lab-1"
        sessionId="sess-novis"
        modelId="text/only"
        onModelChange={onModelChange}
        onSend={() => {}}
        onStop={() => {}}
        onResume={() => {}}
      />,
    );

    await waitFor(() => {
      const btn = screen.getByRole("button", { name: "Attach image" });
      expect(btn.getAttribute("aria-disabled")).toBe("true");
    });
    expect(screen.getByText(/does not support images/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Switch to vision model/i }));
    expect(onModelChange).toHaveBeenCalledWith("vision/pro");
  });

  it("uses SPA <Link to='/models'> for admins when no vision alternative model exists", async () => {
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/skills") return { data: [] };
      if (path === "/api/agent/tools") return { data: [] };
      if (path === "/api/llm/available") {
        return {
          data: [{ id: "text/only", context: 64000, tools: true, supports_vision: false }],
        };
      }
      if (path === "/api/labs/{lab_id}") return { data: { hosts: {}, scope: { in_scope: [] } } };
      return { data: undefined };
    }) as never);

    const store = createStore("sess-novis-link");
    render(
      <MemoryRouter initialEntries={["/chat/sess-novis-link"]}>
        <Routes>
          <Route
            path="/chat/:sessionId"
            element={(
              <Composer
                store={store}
                canChat
                canConfigureModels
                labId="lab-1"
                sessionId="sess-novis-link"
                modelId="text/only"
                onSend={() => {}}
                onStop={() => {}}
                onResume={() => {}}
              />
            )}
          />
          <Route path="/models" element={<div data-testid="models-route">Models Settings</div>} />
        </Routes>
      </MemoryRouter>,
    );

    const link = await screen.findByRole("link", { name: "Configure vision model" });
    expect(link.getAttribute("href")).toBe("/models");
    fireEvent.click(link);
    expect(await screen.findByTestId("models-route")).toBeTruthy();
  });

  it("shows plain text guidance without /models link for non-admin users when no vision model exists", async () => {
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/skills") return { data: [] };
      if (path === "/api/agent/tools") return { data: [] };
      if (path === "/api/llm/available") {
        return {
          data: [{ id: "text/only", context: 64000, tools: true, supports_vision: false }],
        };
      }
      if (path === "/api/labs/{lab_id}") return { data: { hosts: {}, scope: { in_scope: [] } } };
      return { data: undefined };
    }) as never);

    const store = createStore("sess-novis-student");
    render(
      <MemoryRouter initialEntries={["/chat/sess-novis-student"]}>
        <Composer
          store={store}
          canChat
          labId="lab-1"
          sessionId="sess-novis-student"
          modelId="text/only"
          onSend={() => {}}
          onStop={() => {}}
          onResume={() => {}}
        />
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.getByText(/Ask an admin to configure a vision model/i)).toBeTruthy());
    expect(screen.queryByRole("link", { name: /Configure vision model/i })).toBeNull();
  });

  it("opens slash skill autocomplete downward when menuPlacement='down'", async () => {
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/skills") {
        return {
          data: [{
            slug: "web-recon", scope: "builtin", title: "Web Recon",
            description: "Structured discovery", modes: ["plan"], services: ["http"], editable: false,
          }],
        };
      }
      if (path === "/api/agent/tools") return { data: [] };
      return { data: undefined };
    }) as never);

    const store = createStore("sess-down");
    render(
      <Composer
        store={store}
        canChat
        menuPlacement="down"
        onSend={() => {}}
        onStop={() => {}}
        onResume={() => {}}
      />,
    );

    const input = screen.getByLabelText("Message the agent");
    fireEvent.change(input, { target: { value: "/" } });
    const listbox = await screen.findByRole("listbox", { name: "Skills" });
    expect(listbox.className).toContain("down");
  });

  it("refreshes access token once on 401 attachment upload and surfaces backend Problem.message", async () => {
    const xhrs: FakeXhrInstance[] = [];
    const restoreXhr = installFakeXhr(xhrs);
    let currentToken = "expired-tok";
    vi.spyOn(api, "token").mockImplementation(() => currentToken);
    const refreshSpy = vi.spyOn(api, "refresh").mockImplementation(async () => {
      currentToken = "fresh-tok";
      return true;
    });
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/skills") return { data: [] };
      if (path === "/api/agent/tools") return { data: [] };
      if (path === "/api/llm/available") return { data: [{ id: "vision/model", context: 128000, tools: true, supports_vision: true }] };
      if (path === "/api/labs/{lab_id}") return { data: { hosts: {}, scope: { in_scope: [] } } };
      return { data: undefined };
    }) as never);
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:preview-401");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);

    try {
      const store = createStore("sess-401");
      render(
        <Composer
          store={store}
          canChat
          labId="lab-1"
          sessionId="sess-401"
          modelId="vision/model"
          onSend={() => {}}
          onStop={() => {}}
          onResume={() => {}}
        />,
      );
      const fileInput = screen.getByLabelText("Attach image files") as HTMLInputElement;
      const png = new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], "retry.png", { type: "image/png" });
      fireEvent.change(fileInput, { target: { files: [png] } });

      await waitFor(() => expect(xhrs).toHaveLength(1));
      expect(xhrs[0]!.headers.Authorization).toBe("Bearer expired-tok");
      xhrs[0]!.status = 401;
      xhrs[0]!.responseText = JSON.stringify({ code: "unauthorized", message: "token expired" });
      xhrs[0]!.onload?.();

      await waitFor(() => expect(xhrs).toHaveLength(2));
      expect(refreshSpy).toHaveBeenCalledTimes(1);
      expect(xhrs[1]!.headers.Authorization).toBe("Bearer fresh-tok");
      xhrs[1]!.status = 400;
      xhrs[1]!.responseText = JSON.stringify({ code: "invalid_image", message: "corrupt PNG payload" });
      xhrs[1]!.onload?.();

      await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("corrupt PNG payload"));
    } finally {
      restoreXhr();
    }
  });
});
