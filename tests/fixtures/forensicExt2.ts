/** A single ext2 block group at an unaligned offset. No host mount or mkfs. */
export const forensicExt2 = () => {
  const block = 1024;
  const image = Buffer.alloc(64 * block);
  const superblock = image.subarray(block);
  superblock.writeUInt32LE(16, 0); // inodes
  superblock.writeUInt32LE(64, 4); // blocks
  superblock.writeUInt32LE(54, 12); // free blocks
  superblock.writeUInt32LE(5, 16); // free inodes
  superblock.writeUInt32LE(1, 20); // first data block
  superblock.writeUInt32LE(8192, 32); // blocks per group
  superblock.writeUInt32LE(8192, 36); // fragments per group
  superblock.writeUInt32LE(16, 40); // inodes per group
  superblock.writeUInt16LE(0xef53, 56);
  superblock.writeUInt16LE(1, 58); // clean
  superblock.writeUInt32LE(1, 76); // dynamic revision
  superblock.writeUInt32LE(11, 84); // first ordinary inode
  superblock.writeUInt16LE(128, 88);
  superblock.writeUInt32LE(2, 96); // directory records include type
  const group = image.subarray(2 * block);
  group.writeUInt32LE(3, 0); // block bitmap
  group.writeUInt32LE(4, 4); // inode bitmap
  group.writeUInt32LE(5, 8); // inode table
  group.writeUInt16LE(54, 12);
  group.writeUInt16LE(5, 14);
  group.writeUInt16LE(1, 16);
  image.writeUInt16LE(0x1ff, 3 * block); // blocks 1..9 allocated
  image.writeUInt16LE(0x7ff, 4 * block); // inodes 1..11 allocated

  const inode = (id: number, size: number, links: number, blocks: number[]) => {
    const record = image.subarray(5 * block + (id - 1) * 128);
    record.writeUInt16LE(id === 2 ? 0x41ed : 0x81a4, 0);
    record.writeUInt32LE(size, 4);
    if (!links) record.writeUInt32LE(123, 20); // deletion time
    record.writeUInt16LE(links, 26);
    record.writeUInt32LE(blocks.length * 2, 28);
    blocks.forEach((value, i) => record.writeUInt32LE(value, 40 + i * 4));
  };
  inode(2, block, 2, [7]);
  inode(11, 4, 1, [8]);
  inode(12, 2 * block + 4, 0, [10, 8, 11]); // live file now owns the middle block

  const dirent = (at: number, id: number, name: string, length: number) => {
    const record = image.subarray(7 * block + at);
    record.writeUInt32LE(id, 0);
    record.writeUInt16LE(length, 4);
    record[6] = name.length;
    record[7] = id === 2 ? 2 : 1;
    record.write(name, 8);
  };
  dirent(0, 2, ".", 12);
  dirent(12, 2, "..", 12);
  dirent(24, 11, "live", block - 24);
  dirent(36, 12, "gone", block - 36); // retained in the previous record's unused space
  image.write("liveSLACK", 8 * block);
  image.write("LAST", 11 * block - 4);
  image.write("TAIL", 11 * block);
  const prefix = Buffer.from("prefix!");
  return { bytes: Buffer.concat([prefix, image]), file_offset: prefix.length };
};
