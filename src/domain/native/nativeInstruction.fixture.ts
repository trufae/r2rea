/** Synthetic instruction records for parser tests. */
export const compactReference = () => ({
  source_address: "0x401000",
  target_address: "0x402000",
  type: "COMPUTED_CALL",
  call: true,
  jump: false,
  indirect: false,
  computed: true,
  operand_index: 1,
  data: false,
  read: false,
  write: false,
  primary: false,
  provenance: "ghidra-reference-manager",
  source: "analysis",
});
