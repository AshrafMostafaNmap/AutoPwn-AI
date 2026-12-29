import { describe, expect, it } from "vitest";

import { problemText } from "./problem";

describe("problemText", () => {
  it("reads the backend Problem message", () => {
    expect(problemText({ code: "weak_password", message: "that password is too easy to guess" }))
      .toBe("that password is too easy to guess");
  });
  it("joins a FastAPI validation detail array", () => {
    expect(problemText({ detail: [{ msg: "field required" }, { msg: "too long" }] })).toBe("field required; too long");
  });
  it("falls back when there is nothing useful", () => {
    expect(problemText(null, "nope")).toBe("nope");
    expect(problemText({}, "nope")).toBe("nope");
  });
});
