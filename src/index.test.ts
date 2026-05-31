import { describe, expect, it } from "vitest";
import {
  breachDetailsUrl,
  breachSubjectId,
  breachWebUrl,
  breachesUrl,
  cleanText,
  labelsFromBreach,
  listWindow,
  matchesConfiguredFilters,
  matchesFilters,
  nativeStatus,
  parseBreachSubjectId,
  priorityFromBreach,
  sortBreaches,
  statusFromBreach,
  subjectFromBreach,
  toIso,
} from "./index";

const config = {
  apiUrl: "https://haveibeenpwned.com/api/v3",
  webUrl: "https://haveibeenpwned.com",
  includeUnverified: true,
  limit: 100,
};

const breach = {
  Name: "Adobe",
  Title: "Adobe",
  Domain: "adobe.com",
  BreachDate: "2013-10-04",
  AddedDate: "2013-12-04T00:00:00Z",
  ModifiedDate: "2022-05-15T23:52:49Z",
  PwnCount: 152445165,
  Description: "<p>In October 2013, Adobe suffered a breach exposing email addresses &amp; password hints.</p>",
  LogoPath: "https://haveibeenpwned.com/Content/Images/PwnedLogos/Adobe.png",
  DataClasses: ["Email addresses", "Password hints", "Passwords", "Usernames"],
  IsVerified: true,
  IsFabricated: false,
  IsSensitive: false,
  IsRetired: false,
  IsSpamList: false,
  IsMalware: false,
  IsSubscriptionFree: true,
};

describe("HIBP breach helpers", () => {
  it("cleans text, builds ids, and parses ids", () => {
    expect(cleanText("<p>Emails &amp; passwords</p>")).toBe("Emails & passwords");
    expect(breachSubjectId(breach)).toBe("hibp.breach:Adobe");
    expect(parseBreachSubjectId("hibp.breach:Adobe")).toBe("Adobe");
    expect(parseBreachSubjectId("Atlas%20Menu")).toBe("Atlas Menu");
    expect(() => parseBreachSubjectId("hibp.breach:")).toThrow(/expected id/);
  });

  it("builds API and web URLs", () => {
    expect(breachesUrl(config).toString()).toBe("https://haveibeenpwned.com/api/v3/breaches?truncateResponse=false");
    expect(breachesUrl({ ...config, domain: "adobe.com", includeUnverified: false }).toString()).toBe(
      "https://haveibeenpwned.com/api/v3/breaches?truncateResponse=false&domain=adobe.com&includeUnverified=false",
    );
    expect(breachDetailsUrl(config, "Adobe").toString()).toBe("https://haveibeenpwned.com/api/v3/breach/Adobe?truncateResponse=false");
    expect(breachWebUrl(config, breach)).toBe("https://haveibeenpwned.com/PwnedWebsites#Adobe");
  });

  it("maps status, priority, and labels", () => {
    expect(nativeStatus(breach)).toBe("verified");
    expect(nativeStatus({ ...breach, IsSensitive: true })).toBe("sensitive");
    expect(nativeStatus({ ...breach, IsSpamList: true })).toBe("spam-list");
    expect(nativeStatus({ ...breach, IsMalware: true })).toBe("malware");
    expect(nativeStatus({ ...breach, IsRetired: true })).toBe("retired");
    expect(nativeStatus({ ...breach, IsVerified: false })).toBe("unverified");
    expect(statusFromBreach(breach)).toBe("done");
    expect(priorityFromBreach(breach)).toBe(4);
    expect(priorityFromBreach({ ...breach, PwnCount: 10_000, IsVerified: true })).toBe(2);
    expect(priorityFromBreach({ ...breach, IsSensitive: true })).toBe(4);
    expect(labelsFromBreach(breach)).toEqual([
      "hibp",
      "breach",
      "verified",
      "domain:adobe-com",
      "data:email-addresses",
      "data:password-hints",
      "data:passwords",
      "data:usernames",
    ]);
  });

  it("maps breaches to Animus subjects", () => {
    const subject = subjectFromBreach(config, breach, "2026-05-31T00:10:00.000Z");
    expect(subject.id).toBe("hibp.breach:Adobe");
    expect(subject.kind).toBe("hibp.breach");
    expect(subject.title).toBe("Adobe breach");
    expect(subject.status).toBe("done");
    expect(subject.native_status).toBe("verified");
    expect(subject.priority).toBe(4);
    expect(subject.created_at).toBe("2013-10-04T00:00:00.000Z");
    expect(subject.updated_at).toBe("2022-05-15T23:52:49.000Z");
    expect(subject.custom?.pwn_count).toBe(152445165);
    expect(subject.custom?.data_classes).toContain("Email addresses");
  });

  it("filters and sorts breaches", () => {
    expect(matchesConfiguredFilters(config, breach)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, domain: "adobe" }, breach)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, dataClass: "passwords" }, breach)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, query: "password hints" }, breach)).toBe(true);
    expect(matchesConfiguredFilters({ ...config, includeUnverified: false }, { ...breach, IsVerified: false })).toBe(false);
    expect(matchesConfiguredFilters({ ...config, domain: "example.org" }, breach)).toBe(false);
    expect(matchesFilters(config, breach, { status: ["done"] })).toBe(true);
    expect(matchesFilters(config, breach, { labels_all: ["domain:adobe-com", "data:passwords"] })).toBe(true);
    expect(sortBreaches([{ ...breach, Name: "Older", ModifiedDate: "2020-01-01T00:00:00Z" }, breach])[0]?.Name).toBe("Adobe");
  });

  it("windows paginated lists and normalizes dates", () => {
    expect(listWindow([1, 2, 3, 4], { cursor: "1", limit: 2 }, 50)).toEqual({ items: [2, 3], nextCursor: "3" });
    expect(listWindow([1, 2, 3], {}, 2)).toEqual({ items: [1, 2], nextCursor: "2" });
    expect(toIso("2013-10-04")).toBe("2013-10-04T00:00:00.000Z");
  });
});
