/*
 * Fuzz the RTEMS File System (cpukit/libfs/src/rfs) on a disk image: rtems_rfs_fs_open()
 * superblock and group parsing, then a walk of the tree from the root inode — directory
 * blocks (rtems_rfs_dir_read, dir-hash lookups), inode/block-map traversal, file reads,
 * symlink reads, and a create/write/unlink round on the root directory (bitmaps, group
 * allocation, buffer release with the held-buffer limit).
 *
 * Input: byte 0 = open flags (bits 0-2: BITMAPS_HOLD, NO_LOCAL_CACHE, FORCE_OPEN) and the
 * held-buffer limit (bits 4-6, +1: 1..8 — the mount glue rtems_rfs_rtems_initialise() rejects
 * 0 since acb78c0c8c, so 0 is outside the API contract); the rest is the disk image in
 * 512-byte media blocks, served by the RAM block device in mayhem/shim/rfs_ramdisk.c.
 */
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <rtems/rfs/rtems-rfs-dir.h>
#include <rtems/rfs/rtems-rfs-file-system.h>
#include <rtems/rfs/rtems-rfs-file.h>
#include <rtems/rfs/rtems-rfs-inode.h>
#include <rtems/rfs/rtems-rfs-link.h>

void rfs_ramdisk_attach(unsigned char *image, size_t size, uint32_t media_block_size);

static volatile uint32_t sink;
static int budget;

static void read_file(rtems_rfs_file_system *fs, rtems_rfs_ino ino)
{
  rtems_rfs_file_handle *fh;
  rtems_rfs_pos pos;
  if (rtems_rfs_file_open(fs, ino, O_RDONLY, &fh) != 0)
    return;
  for (int i = 0; i < 16; ++i) {
    size_t avail;
    if (rtems_rfs_file_io_start(fh, &avail, true) != 0 || avail == 0)
      break;
    sink += ((const uint8_t *)rtems_rfs_file_data(fh))[avail - 1];
    if (rtems_rfs_file_io_end(fh, avail, true) != 0)
      break;
  }
  rtems_rfs_file_seek(fh, 0, &pos);
  rtems_rfs_file_close(fs, fh);
}

static void walk(rtems_rfs_file_system *fs, rtems_rfs_ino ino, int depth)
{
  rtems_rfs_inode_handle inode;
  rtems_rfs_pos_rel offset = 0;
  uint16_t mode;

  if (depth > 6 || --budget < 0)
    return;
  if (rtems_rfs_inode_open(fs, ino, &inode, true) != 0)
    return;
  mode = rtems_rfs_inode_get_mode(&inode);
  if (RTEMS_RFS_S_ISREG(mode)) {
    rtems_rfs_inode_close(fs, &inode);
    read_file(fs, ino);
    return;
  }
  if (RTEMS_RFS_S_ISLNK(mode)) {
    char target[256];
    size_t len;
    rtems_rfs_inode_close(fs, &inode);
    if (rtems_rfs_symlink_read(fs, ino, target, sizeof(target), &len) == 0)
      sink += (uint32_t)len;
    return;
  }
  if (!RTEMS_RFS_S_ISDIR(mode)) {
    rtems_rfs_inode_close(fs, &inode);
    return;
  }
  for (int n = 0; n < 64 && budget > 0; ++n) {
    struct dirent de;
    size_t len = 0;
    rtems_rfs_ino child;
    uint32_t doff;
    if (rtems_rfs_dir_read(fs, &inode, offset, &de, &len) != 0 || len == 0)
      break;
    offset += len;
    if (strcmp(de.d_name, ".") == 0 || strcmp(de.d_name, "..") == 0)
      continue;
    /* Hash lookup of the same name, then descend. */
    if (rtems_rfs_dir_lookup_ino(fs, &inode, de.d_name, (int)strlen(de.d_name), &child,
                                 &doff) == 0)
      sink += child;
    walk(fs, (rtems_rfs_ino)de.d_ino, depth + 1);
  }
  rtems_rfs_inode_close(fs, &inode);
}

static void modify(rtems_rfs_file_system *fs)
{
  rtems_rfs_ino ino;
  rtems_rfs_file_handle *fh;
  static const char name[] = "fuzz.txt";
  if (rtems_rfs_inode_create(fs, RTEMS_RFS_ROOT_INO, name, sizeof(name) - 1,
                             S_IFREG | 0644, 1, 0, 0, &ino) != 0)
    return;
  if (rtems_rfs_file_open(fs, ino, O_RDWR, &fh) == 0) {
    size_t avail;
    if (rtems_rfs_file_io_start(fh, &avail, false) == 0 && avail > 0) {
      memset(rtems_rfs_file_data(fh), 'A', avail < 100 ? avail : 100);
      rtems_rfs_file_io_end(fh, avail < 100 ? avail : 100, false);
    }
    rtems_rfs_file_close(fs, fh);
  }
  rtems_rfs_unlink(fs, RTEMS_RFS_ROOT_INO, ino, 0, rtems_rfs_unlink_dir_denied);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  rtems_rfs_file_system *fs;
  unsigned char *image;
  uint32_t flags, max_held;
  size_t image_size;

  if (size < 1 + 512 || size > 1 + (4u << 20))
    return -1;
  flags = data[0] & 0x7;
  max_held = ((data[0] >> 4) & 0x7) + 1;
  image_size = (size - 1) / 512 * 512;
  image = malloc(image_size);
  memcpy(image, data + 1, image_size);
  rfs_ramdisk_attach(image, image_size, 512);
  budget = 256;
  if (rtems_rfs_fs_open("/dev/fuzz", NULL, flags, max_held, &fs) == 0) {
    walk(fs, RTEMS_RFS_ROOT_INO, 0);
    modify(fs);
    rtems_rfs_fs_close(fs);
  }
  rfs_ramdisk_attach(NULL, 0, 512);
  free(image);
  return 0;
}
