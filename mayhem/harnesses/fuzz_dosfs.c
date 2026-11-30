/*
 * Fuzz RTEMS' own FAT layer (cpukit/libfs/src/dosfs: fat.c, fat_file.c,
 * fat_fat_operations.c) on a volume image: fat_init_volume_info() boot-record/BPB and FAT32
 * FSInfo parsing, then the root directory opened and sized the way msdos_initialize_support()
 * does, its entries' first clusters followed through fat_file_read()/fat_file_size() (FAT
 * chain walking for FAT12/16/32), and fat_shutdown_drive(). The msdos_* directory layer above
 * it needs RTEMS libio and is not built. Input: the disk image in 512-byte sectors, served by
 * the RAM block device in mayhem/shim/rfs_ramdisk.c (msdos-layer callbacks: shim/msdos_stubs.c).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "fat.h"
#include "fat_file.h"

void rfs_ramdisk_attach(unsigned char *image, size_t size, uint32_t media_block_size);

static volatile uint32_t sink;


static void read_chain(fat_fs_info_t *fs, uint32_t cln, fat_file_type_t type, uint32_t ofs)
{
  fat_dir_pos_t pos;
  fat_file_fd_t *fd;
  static uint8_t buf[8192];
  fat_dir_pos_init(&pos);
  pos.sname.cln = 1; /* distinct directory slot per entry so fat_file_open makes a new fd */
  pos.sname.ofs = ofs;
  if (fat_file_open(fs, &pos, &fd) != RC_OK)
    return;
  fd->fat_file_type = type;
  fd->size_limit = 0x200000;
  fd->cln = cln;
  fd->map.file_cln = 0;
  fd->map.disk_cln = cln;
  if (type == FAT_DIRECTORY) {
    if (fat_file_size(fs, fd) == RC_OK)
      sink += fd->fat_file_size;
  } else {
    fd->fat_file_size = sizeof(buf);
  }
  ssize_t n = fat_file_read(fs, fd, 0, sizeof(buf), buf);
  if (n > 0)
    sink += buf[n - 1];
  fat_file_close(fs, fd);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static fat_fs_info_t fs;
  fat_dir_pos_t root_pos;
  fat_file_fd_t *root;
  static uint8_t dir[16384];
  unsigned char *image;
  size_t image_size;

  if (size < 512 || size > (4u << 20))
    return -1;
  image_size = size / 512 * 512;
  image = malloc(image_size);
  memcpy(image, data, image_size);
  rfs_ramdisk_attach(image, image_size, 512);
  memset(&fs, 0, sizeof(fs));

  if (fat_init_volume_info(&fs, "/dev/fuzz") == RC_OK) {
    fat_dir_pos_init(&root_pos);
    root_pos.sname.cln = FAT_ROOTDIR_CLUSTER_NUM;
    if (fat_file_open(&fs, &root_pos, &root) == RC_OK) {
      int ok = 1;
      root->fat_file_type = FAT_DIRECTORY;
      root->size_limit = 0x200000;
      root->cln = fs.vol.rdir_cl;
      root->map.file_cln = 0;
      root->map.disk_cln = root->cln;
      if (root->cln == 0)
        root->fat_file_size = fs.vol.rdir_size;
      else
        ok = fat_file_size(&fs, root) == RC_OK;
      if (ok) {
        uint32_t len = root->fat_file_size < sizeof(dir) ? root->fat_file_size : sizeof(dir);
        ssize_t n = fat_file_read(&fs, root, 0, len, dir);
        /* Follow each short-name entry's first cluster (FAT32 high word at 20). */
        for (ssize_t off = 0; off + 32 <= n && off < 32 * 32; off += 32) {
          const uint8_t *e = dir + off;
          uint32_t cln;
          if (e[0] == 0)
            break;
          if (e[0] == 0xE5 || (e[11] & 0x0F) == 0x0F)
            continue;
          cln = (uint32_t)e[26] | ((uint32_t)e[27] << 8) | ((uint32_t)e[20] << 16) |
                ((uint32_t)e[21] << 24);
          if (cln >= 2)
            read_chain(&fs, cln, (e[11] & 0x10) ? FAT_DIRECTORY : FAT_FILE, (uint32_t)off);
        }
      }
      fat_file_close(&fs, root);
    }
    fat_shutdown_drive(&fs);
  }
  rfs_ramdisk_attach(NULL, 0, 512);
  free(image);
  return 0;
}
