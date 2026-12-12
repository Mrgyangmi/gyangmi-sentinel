import { describe, expect, it } from "vitest";
import { formatBytes } from "../components/panels";
import { enrollCommand, parseLogFiles } from "./EndpointsPage";

describe("parseLogFiles", () => {
  it("parses '<log type> <path>' lines and skips blanks", () => {
    expect(parseLogFiles("linux_auth /var/log/auth.log\n\n  zeek /opt/zeek/logs/current/conn.log ")).toEqual({
      files: [
        { log_type: "linux_auth", path: "/var/log/auth.log" },
        { log_type: "zeek", path: "/opt/zeek/logs/current/conn.log" },
      ],
    });
  });

  it("reports the first bad line", () => {
    expect(parseLogFiles("linux_auth /ok\nnginx /var/log/nginx.log").error).toMatch(/^Line 2:/);
    expect(parseLogFiles("linux_auth relative/path").error).toMatch(/^Line 1:/);
  });
});

describe("enrollCommand", () => {
  it("adds --allow-http only for plain http servers", () => {
    expect(enrollCommand("https://siem.example.com", "gse_abc")).toContain("--server https://siem.example.com --token gse_abc\n");
    expect(enrollCommand("http://localhost:8080", "gse_abc")).toContain("--token gse_abc --allow-http");
  });
});

describe("formatBytes", () => {
  it("uses binary units", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(5 * 1024 ** 3)).toBe("5.0 GB");
    expect(formatBytes(undefined)).toBe("—");
  });
});
