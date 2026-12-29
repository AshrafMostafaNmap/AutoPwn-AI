import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { client } from "../../shared/api/client";
import Models from "./Models";

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("Models page vtabs, dynamic discovery, usage budgets, and poll cleanup", () => {
  it("renders vertical tabs, shows zero static models before key setup, and loads live models after key setup", async () => {
    let keySet = false;
    const getSpy = vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/llm/config") {
        return {
          data: {
            models: [],
            keys: keySet ? [{ name: "OPENAI_API_KEY", hint: "…9999", set: true }] : [],
            providers: [
              {
                id: "openai",
                label: "OpenAI",
                key_name: "OPENAI_API_KEY",
                needs_key: true,
                needs_api_base: false,
                note: "",
                api_base: "",
                catalog_status: keySet ? "ready" : "empty",
                catalog_count: keySet ? 1 : 0,
                catalog_error: "",
                catalog_fetched_at: keySet ? 100 : null,
              },
            ],
            defaults: {},
            fallbacks: [],
            user_budget: 200000,
            lab_budget: 0,
          },
        };
      }
      if (path === "/api/llm/catalog") {
        return {
          data: keySet
            ? {
                provider: "openai",
                status: "ready",
                fetched_at: 100,
                api_base: "",
                error: "",
                models: [{ id: "openai/gpt-4.1-live", tools: true, context: 128000, price_in: null, price_out: null }],
              }
            : { provider: "openai", status: "empty", fetched_at: null, api_base: "", error: "", models: [] },
        };
      }
      return { data: undefined };
    }) as never);

    const putSpy = vi.spyOn(client, "PUT").mockImplementation((async (path: string) => {
      if (path === "/api/llm/keys/{name}") {
        keySet = true;
        return { data: undefined };
      }
      return { data: { id: "openai/gpt-4.1-live" } };
    }) as never);

    render(<Models />);
    await waitFor(() => expect(screen.getByRole("tab", { name: "Providers" })).toBeTruthy());
    expect(screen.getByRole("tab", { name: "Providers" }).getAttribute("aria-selected")).toBe("true");
    expect(screen.getByRole("tab", { name: "Catalog" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Defaults" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Usage & budgets" })).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "Catalog" }));
    await waitFor(() => {
      expect(screen.getByText(/Set an API key for OpenAI/i)).toBeTruthy();
    });
    expect(screen.queryByText("openai/gpt-4.1-live")).toBeNull();

    fireEvent.click(screen.getByRole("tab", { name: "Providers" }));
    fireEvent.click(screen.getByRole("button", { name: "Set key" }));
    fireEvent.change(screen.getByLabelText("OpenAI API key"), { target: { value: "sk-live-secret-9999" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() => expect(putSpy).toHaveBeenCalled());
    fireEvent.click(screen.getByRole("tab", { name: "Catalog" }));
    await waitFor(() => {
      expect(screen.getByText("openai/gpt-4.1-live")).toBeTruthy();
    });
    expect(getSpy).toHaveBeenCalled();
  });

  it("defaults to the first ready provider and filters live catalog by Tools and Free toggles", async () => {
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/llm/config") {
        return {
          data: {
            models: [],
            keys: [{ name: "OPENROUTER_API_KEY", hint: "…4321", set: true }],
            providers: [
              {
                id: "anthropic", label: "Anthropic", key_name: "ANTHROPIC_API_KEY",
                needs_key: true, needs_api_base: false, note: "", api_base: "",
                catalog_status: "empty", catalog_count: 0, catalog_error: "", catalog_fetched_at: null,
              },
              {
                id: "openrouter", label: "OpenRouter", key_name: "OPENROUTER_API_KEY",
                needs_key: true, needs_api_base: false, note: "", api_base: "",
                catalog_status: "ready", catalog_count: 3, catalog_error: "", catalog_fetched_at: 200,
              },
            ],
            defaults: {},
            fallbacks: [],
            user_budget: 200000,
            lab_budget: 0,
          },
        };
      }
      if (path === "/api/llm/catalog") {
        return {
          data: {
            provider: "openrouter",
            status: "ready",
            fetched_at: 200,
            api_base: "",
            error: "",
            models: [
              { id: "openrouter/nvidia/nemotron:free", tools: true, context: 1000000, price_in: 0, price_out: 0 },
              { id: "openrouter/google/lyria:free", tools: false, context: 32000, price_in: 0, price_out: 0 },
              { id: "openrouter/anthropic/claude-paid", tools: true, context: 200000, price_in: 3, price_out: 15 },
            ],
          },
        };
      }
      return { data: undefined };
    }) as never);

    render(<Models />);
    fireEvent.click(await screen.findByRole("tab", { name: "Catalog" }));
    await waitFor(() => {
      expect(screen.getByText("Live catalog · OpenRouter")).toBeTruthy();
      expect(screen.getByText("openrouter/nvidia/nemotron:free")).toBeTruthy();
      expect(screen.getByText("openrouter/google/lyria:free")).toBeTruthy();
      expect(screen.getByText("openrouter/anthropic/claude-paid")).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Tools" }));
    expect(screen.getByText("openrouter/nvidia/nemotron:free")).toBeTruthy();
    expect(screen.queryByText("openrouter/google/lyria:free")).toBeNull();
    expect(screen.getByText("openrouter/anthropic/claude-paid")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Free" }));
    expect(screen.getByText("openrouter/nvidia/nemotron:free")).toBeTruthy();
    expect(screen.queryByText("openrouter/anthropic/claude-paid")).toBeNull();
  });

  it("loads LLM usage and updates per-lab budget in Usage & budgets tab", async () => {
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/llm/config") {
        return {
          data: {
            models: [],
            keys: [],
            providers: [{
              id: "openai", label: "OpenAI", key_name: "OPENAI_API_KEY",
              needs_key: true, needs_api_base: false, note: "", api_base: "",
              catalog_status: "empty", catalog_count: 0, catalog_error: "", catalog_fetched_at: null,
            }],
            defaults: {},
            fallbacks: [],
            user_budget: 200000,
            lab_budget: 500000,
          },
        };
      }
      if (path === "/api/llm/usage") {
        return {
          data: {
            items: [{
              lab_id: "lab-1", user_id: "ana", model: "openai/gpt-4.1",
              calls: 4, tokens_in: 1200, tokens_out: 800, cost: 0.04,
            }],
          },
        };
      }
      if (path === "/api/labs") {
        return { data: [{ id: "lab-1", name: "Web Range", role: "admin", authorized: true, locked: false }] };
      }
      if (path === "/api/labs/{lab_id}/budget") {
        return {
          data: {
            user_limit: 200000, user_used: 2000, user_left: 198000,
            lab_limit: 500000, lab_used: 12000, lab_left: 488000,
          },
        };
      }
      return { data: undefined };
    }) as never);

    const putSpy = vi.spyOn(client, "PUT").mockResolvedValue({
      data: {
        user_limit: 200000, user_used: 2000, user_left: 198000,
        lab_limit: 750000, lab_used: 12000, lab_left: 738000,
      },
    } as never);

    render(<Models />);
    fireEvent.click(await screen.findByRole("tab", { name: "Usage & budgets" }));

    await waitFor(() => expect(screen.getByText("openai/gpt-4.1")).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: /Select lab budget/i }));
    fireEvent.click(await screen.findByRole("option", { name: "Web Range" }));
    await waitFor(() => expect(screen.getByText("12,000")).toBeTruthy());
    const labBudgetInput = await screen.findByLabelText("Lab token budget override");
    fireEvent.change(labBudgetInput, { target: { value: "750000" } });
    fireEvent.click(screen.getByRole("button", { name: "Save lab budget" }));

    await waitFor(() => expect(putSpy).toHaveBeenCalledWith(
      "/api/labs/{lab_id}/budget",
      { params: { path: { lab_id: "lab-1" } }, body: { lab_budget: 750000 } },
    ));
  });

  it("aborts pollTest requests and timers cleanly on unmount", async () => {
    let testPolls = 0;
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/llm/config") {
        return {
          data: {
            models: [{
              id: "openai/gpt-4.1", provider: "openai", approved: true, key_name: "OPENAI_API_KEY",
              key_set: true, api_base: "", tools: true, context: 128000, price_in: null, price_out: null,
            }],
            keys: [{ name: "OPENAI_API_KEY", hint: "…9999", set: true }],
            providers: [{
              id: "openai", label: "OpenAI", key_name: "OPENAI_API_KEY",
              needs_key: true, needs_api_base: false, note: "", api_base: "",
              catalog_status: "ready", catalog_count: 1, catalog_error: "", catalog_fetched_at: 100,
            }],
            defaults: {},
            fallbacks: [],
            user_budget: 200000,
            lab_budget: 0,
          },
        };
      }
      if (path === "/api/llm/catalog") {
        return { data: { provider: "openai", status: "ready", fetched_at: 100, api_base: "", error: "", models: [] } };
      }
      if (path === "/api/llm/test/{model_id}") {
        testPolls += 1;
        return { data: { model: "openai/gpt-4.1", status: "pending", ok: null } };
      }
      return { data: undefined };
    }) as never);
    vi.spyOn(client, "POST").mockResolvedValue({ data: { model: "openai/gpt-4.1", status: "pending" } } as never);

    const { unmount } = render(<Models />);
    fireEvent.click(await screen.findByRole("tab", { name: "Catalog" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Test" })).toBeTruthy());

    vi.useFakeTimers();
    fireEvent.click(screen.getByRole("button", { name: "Test" }));
    await act(async () => { await Promise.resolve(); });
    await act(async () => { vi.advanceTimersByTime(1250); await Promise.resolve(); });
    expect(testPolls).toBe(1);

    unmount();
    await act(async () => { vi.advanceTimersByTime(5000); await Promise.resolve(); });
    expect(testPolls).toBe(1);
  });

  it("renders (deleted lab) when lab_id is null and hides empty state copy when usage fetch errors", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    let failUsage = false;
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/llm/config") {
        return {
          data: {
            models: [],
            keys: [],
            providers: [{
              id: "openai", label: "OpenAI", key_name: "OPENAI_API_KEY",
              needs_key: true, needs_api_base: false, note: "", api_base: "",
              catalog_status: "empty", catalog_count: 0, catalog_error: "", catalog_fetched_at: null,
            }],
            defaults: {},
            fallbacks: [],
            user_budget: 200000,
            lab_budget: 0,
          },
        };
      }
      if (path === "/api/labs") return { data: [] };
      if (path === "/api/llm/usage") {
        if (failUsage) return { error: { detail: "Usage unavailable." } };
        return {
          data: {
            items: [{
              lab_id: null, user_id: "ana", model: "openai/gpt-4.1",
              calls: 2, tokens_in: 100, tokens_out: 50, cost: 0.01,
            }],
          },
        };
      }
      return { data: undefined };
    }) as never);

    render(<Models />);
    fireEvent.click(await screen.findByRole("tab", { name: "Usage & budgets" }));
    await waitFor(() => expect(screen.getByText(/ana · \(deleted lab\)/)).toBeTruthy());
    expect(errSpy.mock.calls.some((args) => String(args[0]).includes("same key"))).toBe(false);

    failUsage = true;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("Usage unavailable."));
    expect(screen.queryByText("No LLM calls recorded yet.")).toBeNull();
  });

  it("displays NVIDIA NIM provider, vision badges, and toggles vision on approved models", async () => {
    let visionEnabled = false;
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/llm/config") {
        return {
          data: {
            models: [
              {
                id: "nvidia_nim/meta/llama-3.2-11b-vision-instruct",
                provider: "nvidia_nim",
                approved: true,
                key_name: "NVIDIA_NIM_API_KEY",
                key_set: true,
                api_base: "https://integrate.api.nvidia.com/v1",
                tools: true,
                vision: visionEnabled,
                context: 128000,
                price_in: null,
                price_out: null,
              },
              {
                id: "nvidia_nim/meta/llama-3.1-8b-instruct",
                provider: "nvidia_nim",
                approved: true,
                key_name: "NVIDIA_NIM_API_KEY",
                key_set: true,
                api_base: "https://integrate.api.nvidia.com/v1",
                tools: true,
                vision: false,
                context: 128000,
                price_in: null,
                price_out: null,
              },
            ],
            keys: [{ name: "NVIDIA_NIM_API_KEY", hint: "…1234", set: true }],
            providers: [{
              id: "nvidia_nim",
              label: "NVIDIA NIM",
              key_name: "NVIDIA_NIM_API_KEY",
              needs_key: true,
              needs_api_base: false,
              note: "NVIDIA build.nvidia.com / NIM models",
              api_base: "https://integrate.api.nvidia.com/v1",
              catalog_status: "ready",
              catalog_count: 2,
              catalog_error: "",
              catalog_fetched_at: 300,
            }],
            defaults: {},
            fallbacks: [],
            user_budget: 200000,
            lab_budget: 0,
          },
        };
      }
      if (path === "/api/llm/catalog") {
        return {
          data: {
            provider: "nvidia_nim",
            status: "ready",
            fetched_at: 300,
            api_base: "https://integrate.api.nvidia.com/v1",
            error: "",
            models: [
              { id: "nvidia_nim/qwen/qwen2.5-vl-7b-instruct", tools: true, vision: true, context: 32000, price_in: null, price_out: null },
              { id: "nvidia_nim/meta/llama-3.1-70b-instruct", tools: true, vision: false, context: 128000, price_in: null, price_out: null },
            ],
          },
        };
      }
      return { data: undefined };
    }) as never);

    const putSpy = vi.spyOn(client, "PUT").mockImplementation((async (_path: string, init?: { body?: { vision?: boolean } }) => {
      if (typeof init?.body?.vision === "boolean") visionEnabled = init.body.vision;
      return { data: { id: "nvidia_nim/meta/llama-3.2-11b-vision-instruct" } };
    }) as never);

    render(<Models />);
    await waitFor(() => expect(screen.getByText("NVIDIA NIM")).toBeTruthy());

    fireEvent.click(screen.getByRole("tab", { name: "Catalog" }));
    await waitFor(() => {
      expect(screen.getByText("Live catalog · NVIDIA NIM")).toBeTruthy();
      expect(screen.getByText("nvidia_nim/qwen/qwen2.5-vl-7b-instruct")).toBeTruthy();
    });

    // Only the live catalog model with vision: true shows the vision chip.
    expect(screen.getAllByText("vision")).toHaveLength(1);
    expect(screen.queryByText(/· vision/)).toBeNull();

    const toggle = screen.getByRole("button", { name: "Toggle vision for nvidia_nim/meta/llama-3.2-11b-vision-instruct" });
    expect(toggle.getAttribute("aria-pressed")).toBe("false");

    fireEvent.click(toggle);
    await waitFor(() => expect(putSpy).toHaveBeenCalledWith(
      "/api/llm/models/{model_id}",
      { params: { path: { model_id: "nvidia_nim/meta/llama-3.2-11b-vision-instruct" } }, body: { vision: true } },
    ));
    await waitFor(() => expect(toggle.getAttribute("aria-pressed")).toBe("true"));
    expect(screen.getByText(/· vision/)).toBeTruthy();

    fireEvent.click(toggle);
    await waitFor(() => expect(putSpy).toHaveBeenCalledWith(
      "/api/llm/models/{model_id}",
      { params: { path: { model_id: "nvidia_nim/meta/llama-3.2-11b-vision-instruct" } }, body: { vision: false } },
    ));
    await waitFor(() => expect(toggle.getAttribute("aria-pressed")).toBe("false"));
    expect(screen.queryByText(/· vision/)).toBeNull();

    // Clicking Add on the vision-capable live catalog model forwards vision: true.
    const vlRow = screen.getByText("nvidia_nim/qwen/qwen2.5-vl-7b-instruct").closest("div");
    expect(vlRow).toBeTruthy();
    const addBtn = vlRow?.querySelector("button");
    expect(addBtn).toBeTruthy();
    if (addBtn) fireEvent.click(addBtn);
    await waitFor(() => expect(putSpy).toHaveBeenCalledWith(
      "/api/llm/models/{model_id}",
      {
        params: { path: { model_id: "nvidia_nim/qwen/qwen2.5-vl-7b-instruct" } },
        body: {
          approved: true,
          api_base: "https://integrate.api.nvidia.com/v1",
          tools: true,
          vision: true,
          context: 32000,
          price_in: undefined,
          price_out: undefined,
        },
      },
    ));
    // Vision filter pill filters live catalog strictly to vision-capable models.
    fireEvent.click(screen.getByRole("button", { name: "Vision" }));
    expect(screen.getByText("nvidia_nim/qwen/qwen2.5-vl-7b-instruct")).toBeTruthy();

    // Custom vendor-scoped model IDs preserve the provider prefix (nvidia_nim/meta/...).
    fireEvent.change(screen.getByLabelText("Custom model ID"), { target: { value: "meta/llama-3.2-90b-vision-instruct" } });
    fireEvent.click(screen.getByRole("button", { name: "Add custom" }));
    await waitFor(() => expect(putSpy).toHaveBeenCalledWith(
      "/api/llm/models/{model_id}",
      expect.objectContaining({
        params: { path: { model_id: "nvidia_nim/meta/llama-3.2-90b-vision-instruct" } },
      }),
    ));
  });
});
