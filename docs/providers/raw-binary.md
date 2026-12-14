# Raw images with radare2

For a headerless file, start with the load address and instruction set you
expect. Check the image map before interpreting an address.

```sh
r2rea execute-radare2-command ./image.bin omj --base-address 0x2000 --asm-arch arm --asm-bits 32
```

Here, file offset zero is mapped to `0x2000`. Selecting a base address skips
format detection. The command displays the mapping radare2 created. It does
not prove the original load address, processor or entry point.

Use `r2rea list-radare2-architectures` to see which decoders are installed.
Select a CPU variant with `--asm-cpu` when you know it. Keep the original file
offset and the selected address with your notes. A single mapping cannot
model a bank-switched cartridge or a segmented loader.

## ARM M-profile images

Use the device memory map to identify the vector table. Record the initial
stack pointer and reset vector separately. The low bit in a reset vector
indicates Thumb state. Clear it when comparing the address with the image map.
A vector outside the mapped file can point to another memory region.

See [the radare2 guide](../reverse-engineering-tools.md) for running one
command or continuing in a session.
