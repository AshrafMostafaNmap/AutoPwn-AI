import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { client } from "../../shared/api/client";
import Requests from "./Requests";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Requests", () => {
  it("shows an error alert instead of misleading empty state on API failure", async () => {
    vi.spyOn(client, "GET").mockResolvedValue({
      error: { detail: "Could not reach requests API." },
    } as never);

    render(<Requests />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not reach requests API.");
    expect(screen.queryByText(/No pending requests/i)).toBeNull();
  });

  it("shows empty state only when the API succeeds with zero rows", async () => {
    vi.spyOn(client, "GET").mockResolvedValue({ data: [] } as never);

    render(<Requests />);
    expect(await screen.findByText("No pending requests.")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
