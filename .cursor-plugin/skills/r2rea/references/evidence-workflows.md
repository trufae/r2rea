# Evidence and comparisons

Keep the input digest, member path, architecture, tool version and analysis
settings with each result. A function name may be inferred or duplicated.
Use the address and the selected image together. Verify pseudocode against
the relevant instructions before relying on its interpretation.

For two files, use `compare_artifacts` to compare inventories or
`compare_with_radiff2` for a file comparison. For saved investigations,
use `compare_bundles`. Report mismatched scope, omitted pages, engine
differences and unresolved identities. A missing result can reflect a
coverage gap.

Before closing a session, check whether the user wants the evidence saved.
Use `export_evidence_bundle` for a requested local copy. Preserve the chosen
destination, ask before overwriting and report any failure. Do not send files
or evidence to a remote service.
