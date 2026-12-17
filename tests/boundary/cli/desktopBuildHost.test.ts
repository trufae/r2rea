import { expect } from "vitest";
import { cliTest } from "../../support/cli/cliFixture.js";
import { isDoctorProviderId } from "../../../src/domain/doctorProviderIds.js";

cliTest(
  "limits doctor and setup to supported provider workflows",
  async ({ cli }) => {
    expect(isDoctorProviderId("radare2")).toBe(true);
    expect(isDoctorProviderId("desktop_build")).toBe(false);
    const doctor = await cli.run({
      arguments: ["doctor", "--provider", "desktop_build", "--json"],
    });
    expect(doctor.exitCode).toBe(1);
    expect(doctor.json).toMatchObject({
      code: "VALIDATION_ERROR",
      fieldErrors: [expect.objectContaining({ path: "provider.0" })],
    });
    for (const flag of ["--desktop-build", "--install-agentenv"]) {
      const result = await cli.run({
        arguments: ["setup", flag, "--dry-run", "--json"],
      });
      expect(result.exitCode).toBe(1);
      expect(result.json).toMatchObject({
        code: "PARSE_ERROR",
        message: expect.stringContaining(flag),
      });
    }
  },
);
