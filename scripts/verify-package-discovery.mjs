const REQUIRED_HELP_COMMANDS = [
  "setup",
  "update",
  "inspect-artifact",
  "extract-artifact",
  "inspect-with-radare2",
  "compare",
];

const REQUIRED_LLM_TOPICS = [
  "decompile",
  "function",
  "search",
  "inspect",
  "xrefs",
  "trace",
  "capabilities",
  "providers",
  "inspect-artifact",
  "inspect-with-radare2",
];

/** Validate --help, --llms, and doctor output and determine host setup support. */
export async function verifyPackageDiscovery({ commands, cli, environment }) {
  const help = await commands.run(cli, ["--help"], environment);
  const llms = await commands.run(cli, ["--llms"], environment);
  const doctorExecution = await commands.runWithStatus(
    cli,
    ["doctor", "--json"],
    environment,
  );
  const doctor = JSON.parse(doctorExecution.stdout);
  const expectedDoctorHealth =
    (doctor.scope_checks ?? doctor.checks)?.every(({ ok }) => ok) === true;
  const missingHelp = REQUIRED_HELP_COMMANDS.filter(
    (command) => !help.includes(command),
  );
  const missingLlms = REQUIRED_LLM_TOPICS.filter(
    (topic) => !llms.includes(topic),
  );
  if (
    missingHelp.length !== 0 ||
    missingLlms.length !== 0 ||
    doctor.healthy !== expectedDoctorHealth ||
    doctorExecution.status !== (expectedDoctorHealth ? 0 : 1)
  )
    throw new Error(
      `packaged CLI discovery or doctor failed: ${JSON.stringify({ helpSetup: help.includes("setup"), llmsDecompile: llms.includes("decompile"), doctor })}`,
    );
  return {
    supportedSetupHost:
      doctor.checks?.some(({ name, ok }) => name === "node" && ok) === true,
  };
}
