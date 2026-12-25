// Small helpers with no React in them.
import type { Certificate } from "./types";

const DAY = 86_400_000;

export type Status = "valid" | "expiring" | "expired" | "revoked";

export function statusOf(
  item: { not_after: string; revoked_at: string | null },
  now = Date.now(),
): Status {
  if (item.revoked_at) return "revoked";
  const left = new Date(item.not_after).getTime() - now;
  if (left <= 0) return "expired";
  return left <= 30 * DAY ? "expiring" : "valid";
}

export function date(value: string): string {
  return new Date(value).toLocaleDateString(undefined, { dateStyle: "medium" });
}

export function dateTime(value: string): string {
  return new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** "in 12 days", "3 days ago". */
export function relative(value: string, now = Date.now()): string {
  const days = Math.round((new Date(value).getTime() - now) / DAY);
  return new Intl.RelativeTimeFormat(undefined, { numeric: "auto" }).format(
    Math.abs(days) > 60 ? Math.round(days / 30) : days,
    Math.abs(days) > 60 ? "month" : "day",
  );
}

/** Values typed into a box, separated by commas, spaces or new lines. */
export function list(value: string): string[] {
  return value.split(/[\s,]+/).filter(Boolean);
}

/** What to call a certificate: its names, or its subject if it has none. */
export function titleOf(certificate: Pick<Certificate, "names" | "subject" | "serial">): string {
  return certificate.names[0] ?? (certificate.subject || certificate.serial);
}

/** AB:CD:… the way browsers and openssl show it. */
export function colons(hex: string): string {
  const even = hex.length % 2 ? `0${hex}` : hex;
  return (even.toUpperCase().match(/../g) ?? []).join(":");
}

export function fileName(name: string): string {
  return name.replace(/^\*\./, "wildcard.").replace(/[^\w.-]+/g, "-") || "certificate";
}

export function download(name: string, content: string) {
  const url = URL.createObjectURL(new Blob([content], { type: "application/x-pem-file" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

/** Only paths on this site, for the page to return to after signing in. */
export function safePath(path: string | null): string {
  // Browsers drop tabs and line breaks, which would turn "/<tab>/evil.net" into "//evil.net".
  const local = path && /^\/(?![/\\])[\x20-\x7e]*$/.test(path);
  return local && !path.startsWith("/login") ? path : "/";
}
