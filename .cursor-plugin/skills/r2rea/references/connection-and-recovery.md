# Connection and recovery

Check the client's live tool list for R2REA. The user can ask their agent to
run `r2rea doctor --provider radare2` to check the local installation. From
a built checkout, run `node scripts/rea.mjs doctor --provider radare2`.
The corresponding server command is `node scripts/rea.mjs mcp`. Use the
absolute path to the script when starting from another directory.

The CLI and server launch the local radare2 executable directly. The user
can select its absolute path through `REA_R2_COMMAND`. Ask before installing
software, changing registrations or restarting a user's active server.

R2REA and r2mcp are separate servers. A sandbox or tool selection configured
in r2mcp applies only to that instance. Respect the user's choice of server
and restrictions. Never switch servers to work around a denied operation.
Discover the connected server's tools and input schemas from its own catalog.
If a required capability is missing, explain the gap and stop that operation.
