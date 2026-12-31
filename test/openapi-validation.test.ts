import { execFileSync } from "node:child_process";
import { describe, it, expect } from "vitest";

describe("OpenAPI validation", () => {
  it("validates openapi/agentguard.yaml", () => {
    const output = execFileSync("npm", ["run", "validate:openapi"], {
      cwd: process.cwd(),
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"]
    });
    expect(output).toContain("valid");
  });
});