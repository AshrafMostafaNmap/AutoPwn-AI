import { describe, expect, it } from "vitest";

import { bandLevel, datetime, humanBytes, initials, passwordProblem, plural, severityRank, sortBy, when } from "./format";

describe("format", () => {
  it("ranks severities, unknown last", () => {
    expect(severityRank("critical")).toBe(0);
    expect(severityRank("HIGH")).toBe(1);
    expect(severityRank("info")).toBe(4);
    expect(severityRank("bogus")).toBe(5);
    expect(severityRank(null)).toBe(5);
  });

  it("renders relative time", () => {
    const now = 1_000_000;
    expect(when(null, now)).toBe("—");
    expect(when(now - 10, now)).toBe("just now");
    expect(when(now - 120, now)).toBe("2 min ago");
    expect(when(now - 7200, now)).toBe("2 h ago");
    expect(when(now + 30, now)).toBe("in under a minute");
    expect(when(now + 7200, now)).toBe("in 2 h");
  });

  it("passes an explicit UTC time zone through to the locale formatter", () => {
    const ts = Date.UTC(2026, 0, 1, 12) / 1000;
    expect(datetime(ts, "UTC")).toBe(new Date(ts * 1000).toLocaleString(undefined, { timeZone: "UTC" }));
    expect(datetime(ts, "UTC")).not.toBe(datetime(ts, "Africa/Cairo"));
  });

  it("pluralises", () => {
    expect(plural(1, "finding")).toBe("1 finding");
    expect(plural(3, "finding")).toBe("3 findings");
  });

  it("formats byte sizes", () => {
    expect(humanBytes(512)).toBe("512 B");
    expect(humanBytes(2048)).toBe("2.0 KB");
    expect(humanBytes(5 * 1024 * 1024)).toBe("5.0 MB");
    expect(humanBytes(20 * 1024 * 1024 * 1024)).toBe("20 GB");
  });

  it("maps bands to severity-bar levels", () => {
    expect(bandLevel("critical")).toBe("l4");
    expect(bandLevel("high")).toBe("l3");
    expect(bandLevel("info")).toBe("");
    expect(bandLevel("nonsense")).toBe("");
  });

  it("validates a new password", () => {
    expect(passwordProblem("short", "short")).toMatch(/12 characters/);
    expect(passwordProblem("abcdefghijkl", "different")).toMatch(/do not match/);
    expect(passwordProblem("a-strong-enough-pass", "a-strong-enough-pass")).toBe("");
  });

  it("makes initials", () => {
    expect(initials("Ada Lovelace")).toBe("AL");
    expect(initials("root")).toBe("R");
    expect(initials("")).toBe("?");
  });

  it("sorts without mutating", () => {
    const xs = [{ n: 3 }, { n: 1 }, { n: 2 }];
    expect(sortBy(xs, (x) => x.n).map((x) => x.n)).toEqual([1, 2, 3]);
    expect(sortBy(xs, (x) => x.n, "desc").map((x) => x.n)).toEqual([3, 2, 1]);
    expect(xs.map((x) => x.n)).toEqual([3, 1, 2]);
  });
});
