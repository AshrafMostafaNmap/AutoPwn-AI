import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { Markdown } from "./markdown";

describe("Safe React Markdown renderer", () => {
  it("renders paragraphs, headings, lists, bold, inline code, and fenced code blocks", () => {
    const sample = [
      "## Summary",
      "",
      "Found **SQL injection** in `POST /api/login`.",
      "",
      "- Port `80/tcp` open",
      "- Header `X-Powered-By` exposed",
      "",
      "1. Verify scope",
      "2. Capture evidence",
      "",
      "```bash",
      "nmap -sT -p 80 172.30.66.10",
      "```",
    ].join("\n");

    const { container } = render(<Markdown text={sample} />);
    expect(screen.getByText("Summary")).toBeTruthy();
    expect(container.querySelector("strong")?.textContent).toBe("SQL injection");
    expect(container.querySelector("p code")?.textContent).toBe("POST /api/login");
    expect(container.querySelectorAll("ul li")).toHaveLength(2);
    expect(container.querySelectorAll("ol li")).toHaveLength(2);
    expect(container.querySelector("pre.raw.mono code")?.textContent).toBe("nmap -sT -p 80 172.30.66.10");
  });

  it("never parses bold inside inline code and never injects raw HTML", () => {
    const hostile = '<script>alert(1)</script><img src=x onerror=1> `**not bold**`';
    const { container } = render(<Markdown text={hostile} />);
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("strong")).toBeNull();
    expect(container.querySelector("code")?.textContent).toBe("**not bold**");
  });

  it("renders GFM tables, blockquotes, word-boundary italics without mangling snake_case, code copy, and live caret", () => {
    const md = [
      "| Port | Service |",
      "|------|---------|",
      "| 80   | http    |",
      "",
      "> _Paused: waiting_ on http_request and tool_status",
      "",
      "---",
      "",
      "```json",
      '{"ok":true}',
      "```",
    ].join("\n");
    const { container } = render(<Markdown text={md} live />);
    expect(container.querySelectorAll("table.md-table thead th")).toHaveLength(2);
    expect(container.querySelectorAll("table.md-table tbody td")).toHaveLength(2);
    expect(container.querySelector("blockquote em")?.textContent).toBe("Paused: waiting");
    expect(screen.getByText(/http_request and tool_status/)).toBeTruthy();
    expect(container.querySelector("hr.md-hr")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy code" })).toBeTruthy();
    expect(container.querySelector(".stream-cur")).toBeTruthy();
  });

  it("renders semantic H1-H4 headings, nested lists, and safe links blocking javascript:/data:", () => {
    const md = [
      "# Title One",
      "## Title Two",
      "### Title Three",
      "#### Title Four",
      "",
      "- Parent item",
      "  - Nested bullet",
      "    1. Deep ordered",
      "",
      "Check [OWASP](https://owasp.org), [Mail](mailto:sec@example.com), [Bad](javascript:alert(1)), and [Data](data:text/html,hi).",
    ].join("\n");

    const { container } = render(<Markdown text={md} />);
    expect(container.querySelector("h1")?.textContent).toBe("Title One");
    expect(container.querySelector("h2")?.textContent).toBe("Title Two");
    expect(container.querySelector("h3")?.textContent).toBe("Title Three");
    expect(container.querySelector("h4")?.textContent).toBe("Title Four");
    expect(container.querySelector("ul > li > ul > li > ol > li")?.textContent).toBe("Deep ordered");

    const links = [...container.querySelectorAll("a")];
    expect(links.map((a) => a.getAttribute("href"))).toEqual([
      "https://owasp.org/",
      "mailto:sec@example.com",
    ]);
    expect(container.textContent).toContain("Bad");
    expect(container.textContent).toContain("Data");
    expect(container.querySelector('a[href^="javascript:"]')).toBeNull();
    expect(container.querySelector('a[href^="data:"]')).toBeNull();
  });

  it("shows code-block language badge and transitions Copy button to Copied", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const md = ["```python", "print('ok')", "```"].join("\n");
    const { container } = render(<Markdown text={md} />);
    expect(container.querySelector(".code-lang")?.textContent).toBe("python");

    fireEvent.click(screen.getByRole("button", { name: "Copy code" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("print('ok')"));
    expect(await screen.findByRole("button", { name: "Copied code" })).toBeTruthy();
  });
});
