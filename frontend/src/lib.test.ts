import { describe, expect, it } from "vitest";
import { errorText, query } from "./api";
import { colons, fileName, list, relative, safePath, statusOf, titleOf } from "./lib";

const now = Date.parse("2027-01-01T00:00:00Z");

describe("statusOf", () => {
  const at = (not_after: string, revoked_at: string | null = null) =>
    statusOf({ not_after, revoked_at }, now);
  it("tells the four states apart", () => {
    expect(at("2027-06-01T00:00:00Z")).toBe("valid");
    expect(at("2027-01-20T00:00:00Z")).toBe("expiring");
    expect(at("2026-12-31T00:00:00Z")).toBe("expired");
    expect(at("2027-06-01T00:00:00Z", "2026-12-01T00:00:00Z")).toBe("revoked");
  });
});

it("names a certificate", () => {
  expect(titleOf({ names: ["a.example.com"], subject: "CN=x", serial: "1" })).toBe("a.example.com");
  expect(titleOf({ names: [], subject: "", serial: "1f" })).toBe("1f");
});

it("formats values", () => {
  expect(colons("abc")).toBe("0A:BC");
  expect(list(" a.com, b.com\nc.com ")).toEqual(["a.com", "b.com", "c.com"]);
  expect(fileName("*.example.com")).toBe("wildcard.example.com");
  expect(relative("2027-01-13T00:00:00Z", now)).toMatch(/12/);
});

it("only returns to pages on this site", () => {
  expect(safePath("/certificates?q=a")).toBe("/certificates?q=a");
  for (const path of [null, "", "//evil.net", "/\\evil.net", "/\t/evil.net", "https://evil.net", "/login"]) {
    expect(safePath(path)).toBe("/");
  }
});

it("explains errors", () => {
  expect(errorText({ detail: "No such CA" }, 404)).toBe("No such CA");
  expect(errorText({ detail: [{ loc: ["body", "name"], msg: "Field required" }] }, 422)).toBe(
    "name: Field required",
  );
  expect(errorText(null, 502)).toContain("502");
});

it("builds query strings", () => {
  expect(query({ q: "a b", status: undefined, ca: "", limit: 5 })).toBe("?q=a+b&limit=5");
  expect(query({})).toBe("");
});
