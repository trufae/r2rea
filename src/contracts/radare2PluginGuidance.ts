/** Shared CLI and MCP discovery hint for optional, locally installed plugins. */
export const radare2PluginGuidance =
  "For Android DEX, use classes to find a method address, then dex_method or dex_class with r2garlic. For Flutter Dart AOT headers use r2flutter -jH, for React Native confirm Hermes bytecode with iIj before pd:hf, for Unity IL2CPP metadata use r2unity-ij, and for custom layouts use the r2hexpat plugin with hexpatj and a trusted, explicitly selected .hexpat pattern. Check optional plugins with r2rea doctor --provider radare2.";
