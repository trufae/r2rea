/** Marks the n32 ABI. */
export const EF_MIPS_ABI2 = 0x00000020;
/** Marks o32 code using n32 conventions. */
export const EF_MIPS_ABI_ON32 = 0x00000040;
export const EF_MIPS_32BITMODE = 0x00000100;
export const EF_MIPS_FP64 = 0x00000200;
export const EF_MIPS_NAN2008 = 0x00000400;

/** Mask for the `EF_MIPS_ABI_*` field; zero leaves the ABI unspecified. */
export const EF_MIPS_ABI = 0x0000f000;
export const EF_MIPS_ABI_O32 = 0x00001000;

/** Mask for the `EF_MIPS_MACH_*` machine variant field. */
export const EF_MIPS_MACH = 0x00ff0000;

/** Mask for the `EF_MIPS_ARCH_ASE_*` field. */
export const EF_MIPS_ARCH_ASE = 0x0f000000;

/** Mask for the `EF_MIPS_ARCH_*` ISA level field. */
export const EF_MIPS_ARCH = 0xf0000000;
export const EF_MIPS_ARCH_1 = 0x00000000;
export const EF_MIPS_ARCH_32 = 0x50000000;
export const EF_MIPS_ARCH_32R2 = 0x70000000;
