import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { Sev } from "./Sev";

describe("Sev", () => {
  it("picks the severity-bar level for the band and shows the label", () => {
    const { container } = render(<Sev band="critical" />);
    expect(container.querySelector(".lv.l4")).toBeTruthy();
    expect(screen.getByText("Critical")).toBeTruthy();
  });
  it("leaves info with no filled bars", () => {
    const { container } = render(<Sev band="info" />);
    expect(container.querySelector(".lv.l4, .lv.l3, .lv.l2, .lv.l1")).toBeNull();
  });
});
