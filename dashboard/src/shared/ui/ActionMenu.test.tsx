import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { ActionMenu } from "./ActionMenu";

describe("ActionMenu", () => {
  it("supports APG ArrowDown/ArrowUp/Home/End navigation, Escape close, and focus restore", () => {
    const onExec = vi.fn();
    const onTech = vi.fn();
    const onAudit = vi.fn();

    render(
      <ActionMenu
        label="Generate report"
        items={[
          { id: "exec", label: "Executive summary", onSelect: onExec },
          { id: "tech", label: "Technical report", onSelect: onTech },
          { id: "audit", label: "Audit bundle", onSelect: onAudit },
        ]}
      />,
    );

    const trigger = screen.getByRole("button", { name: "Generate report" });
    trigger.focus();
    fireEvent.click(trigger);

    const menu = screen.getByRole("menu");
    expect(trigger.getAttribute("aria-expanded")).toBe("true");
    expect(trigger.getAttribute("aria-controls")).toBe(menu.id);

    const items = screen.getAllByRole("menuitem");
    expect(document.activeElement).toBe(items[0]);

    fireEvent.keyDown(menu, { key: "ArrowDown" });
    expect(document.activeElement).toBe(items[1]);

    fireEvent.keyDown(menu, { key: "End" });
    expect(document.activeElement).toBe(items[2]);

    fireEvent.keyDown(menu, { key: "Home" });
    expect(document.activeElement).toBe(items[0]);

    fireEvent.keyDown(menu, { key: "ArrowUp" });
    expect(document.activeElement).toBe(items[2]);

    fireEvent.keyDown(menu, { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
    expect(document.activeElement).toBe(trigger);

    fireEvent.click(trigger);
    fireEvent.click(screen.getByRole("menuitem", { name: "Technical report" }));
    expect(onTech).toHaveBeenCalledOnce();
    expect(screen.queryByRole("menu")).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });
});
