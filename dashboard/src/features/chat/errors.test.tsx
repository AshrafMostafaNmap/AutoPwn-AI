import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ErrorCard } from "./ErrorCard";
import { cleanRawErrorText, detectModelFailureMessage, parseChatError } from "./errors";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("chat error parsing and ErrorCard", () => {
  it("detects italic and plain model failure messages stored by error_status()", () => {
    expect(detectModelFailureMessage("_The model call failed: timeout_")).toBe("timeout");
    expect(detectModelFailureMessage("The model call failed: 429 rate limit")).toBe("429 rate limit");
    expect(detectModelFailureMessage("Normal assistant reply")).toBeNull();
  });

  it("strips LiteLLM prefixes, JSON envelopes, and provider URLs from readable summaries", () => {
    const raw =
      'litellm.BadRequestError: OpenrouterException - {"error":{"message":"Invalid tool schema","code":400}} See https://docs.litellm.ai/docs/exception_mapping';
    const cleaned = cleanRawErrorText(raw);
    expect(cleaned).toBe("Invalid tool schema");
    expect(cleaned).not.toContain("https://");

    const parsed = parseChatError(`_The model call failed: ${raw}_`);
    expect(parsed.headline).toBe("Model request rejected");
    expect(parsed.summary).toBe("Invalid tool schema");
    expect(parsed.hasTechnical).toBe(true);
    expect(parsed.isModelFailure).toBe(true);
    expect(parsed.detail).toContain("https://docs.litellm.ai");
  });

  it("classifies rate limit, timeout, auth, budget, context length, vision, unavailable, and unknown model errors", () => {
    const modelOpt = { isModelFailure: true };
    expect(parseChatError("429 Too Many Requests from provider", modelOpt).headline).toBe("Rate limit reached");
    expect(parseChatError("APITimeoutError: Read timed out", modelOpt).headline).toBe("Request timed out");
    expect(parseChatError("401 invalid api key", modelOpt).headline).toBe("Provider authentication failed");
    expect(parseChatError("budget limit reached", modelOpt).headline).toBe("Model budget exhausted");
    expect(parseChatError("context_length_exceeded: maximum context", modelOpt).headline).toBe("Context limit exceeded");
    expect(parseChatError("Model does not support vision inputs", modelOpt).headline).toBe("Model does not support images");
    expect(parseChatError("503 ServiceUnavailable", modelOpt).headline).toBe("Provider temporarily unavailable");
    expect(parseChatError("404 unknown model", modelOpt).headline).toBe("Model unavailable");
    expect(parseChatError("400 bad request", modelOpt).headline).toBe("Model request rejected");
    expect(parseChatError("Message rejected").summary).toBe("Message rejected");
  });

  it("does not misclassify non-model tool/API errors as LLM provider failures", () => {
    const tool403 = parseChatError("http://10.0.0.5/admin returned 403 Forbidden", {
      defaultHeadline: "http_request failed",
      isModelFailure: false,
    });
    expect(tool403.headline).toBe("http_request failed");
    expect(tool403.summary).toBe("returned 403 Forbidden");
    expect(tool403.summary).not.toMatch(/model|Models settings/i);

    const api404 = parseChatError("Session not found (404)", {
      defaultHeadline: "Request failed",
      isModelFailure: false,
    });
    expect(api404.headline).toBe("Request failed");
    expect(api404.summary).toBe("Session not found (404)");
    expect(api404.summary).not.toMatch(/model|composer/i);

    const tool400 = parseChatError("400 invalid target argument", {
      defaultHeadline: "nmap failed",
      isModelFailure: false,
    });
    expect(tool400.headline).toBe("nmap failed");
    expect(tool400.summary).toBe("400 invalid target argument");
  });

  it("renders collapsed technical details, copies exact raw error, and wires Retry and Dismiss", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const onRetry = vi.fn();
    const onDismiss = vi.fn();
    const raw =
      "_The model call failed: litellm.RateLimitError: 429 Too Many Requests https://openrouter.ai/docs/rate-limits_";

    render(
      <ErrorCard
        raw={raw}
        onRetry={onRetry}
        onDismiss={onDismiss}
      />,
    );

    expect(screen.getByRole("alert")).toBeTruthy();
    expect(screen.getByText("Rate limit reached")).toBeTruthy();
    // Raw LiteLLM URL is hidden behind the collapsed technical toggle by default.
    expect(screen.queryByText(/openrouter\.ai/)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Technical details" }));
    expect(screen.getByText(/openrouter\.ai/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Copy error details" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    expect(String(writeText.mock.calls[0]?.[0] ?? "")).toContain("openrouter.ai");
    expect(await screen.findByRole("button", { name: "Copied error details" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Retry / Continue" }));
    expect(onRetry).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Dismiss error" }));
    expect(onDismiss).toHaveBeenCalledTimes(1);
  });
});
