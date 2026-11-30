/*
 * RAM block device for the RFS and dosfs harnesses and the selftest: the rtems/bdbuf.h + diskdevs subset RFS
 * calls with RTEMS_RFS_USE_LIBBLOCK=1, over an in-memory disk image, plus the three libc
 * calls rtems_rfs_buffer_open/close make on the device node (rtems-rfs-buffer.c is compiled
 * with -Dopen=rfs_dev_open -Dfstat=rfs_dev_fstat -Dclose=rfs_dev_close). Like the real bdbuf,
 * block numbers are in units of the block size set with RTEMS_BLKIO_SETBLKSIZE, which must be
 * a multiple of the media block size and at most RTEMS_BDBUF_BUFFER_MAX_SIZE_DEFAULT (4096).
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <rtems/bdbuf.h>
#include <rtems/error.h>

#define RAMDISK_FD 4242
#define RAMDISK_MAX_BLOCK 4096
#define RAMDISK_MAX_BUFS 1024

static rtems_disk_device ramdisk;
static rtems_bdbuf_buffer *outstanding[RAMDISK_MAX_BUFS];

static int ramdisk_ioctl(rtems_disk_device *dd, unsigned long req, void *argp)
{
  if (req == RTEMS_BLKIO_SETBLKSIZE) {
    uint32_t bs = *(uint32_t *)argp;
    if (bs == 0 || bs > RAMDISK_MAX_BLOCK || bs % dd->media_block_size != 0) {
      errno = EINVAL;
      return -1;
    }
    dd->block_size = bs;
    return 0;
  }
  errno = EINVAL;
  return -1;
}

/* Use `image` (size bytes, owned by the caller) as the disk; drops any leftover buffers. */
void rfs_ramdisk_attach(unsigned char *image, size_t size, uint32_t media_block_size)
{
  for (int i = 0; i < RAMDISK_MAX_BUFS; ++i) {
    if (outstanding[i] != NULL) {
      free(outstanding[i]->buffer);
      free(outstanding[i]);
      outstanding[i] = NULL;
    }
  }
  memset(&ramdisk, 0, sizeof(ramdisk));
  ramdisk.image = image;
  ramdisk.image_size = size;
  ramdisk.media_block_size = media_block_size;
  ramdisk.block_size = media_block_size;
  ramdisk.size = (rtems_blkdev_bnum)(size / media_block_size);
  ramdisk.ioctl = ramdisk_ioctl;
}

int rfs_dev_open(const char *name, int flags, ...)
{
  (void)name;
  (void)flags;
  return RAMDISK_FD;
}

int rfs_dev_fstat(int fd, struct stat *st)
{
  if (fd != RAMDISK_FD) {
    errno = EBADF;
    return -1;
  }
  memset(st, 0, sizeof(*st));
  st->st_mode = S_IFBLK | 0600;
  return 0;
}

int rfs_dev_close(int fd) { return fd == RAMDISK_FD ? 0 : (errno = EBADF, -1); }

int rtems_disk_fd_get_disk_device(int fd, rtems_disk_device **dd)
{
  if (fd != RAMDISK_FD)
    return -1;
  *dd = &ramdisk;
  return 0;
}

static rtems_status_code get_block(rtems_disk_device *dd, rtems_blkdev_bnum block, bool read,
                                   rtems_bdbuf_buffer **bd)
{
  size_t off = (size_t)block * dd->block_size;
  rtems_bdbuf_buffer *b;
  int slot;

  if (block >= dd->image_size / dd->block_size)
    return RTEMS_INVALID_ID;
  for (slot = 0; slot < RAMDISK_MAX_BUFS && outstanding[slot] != NULL; ++slot)
    ;
  if (slot == RAMDISK_MAX_BUFS)
    return RTEMS_IO_ERROR;
  b = calloc(1, sizeof(*b));
  b->buffer = malloc(dd->block_size);
  if (read)
    memcpy(b->buffer, dd->image + off, dd->block_size);
  else
    memset(b->buffer, 0, dd->block_size);
  b->dd = dd;
  b->block = block;
  outstanding[slot] = b;
  *bd = b;
  return RTEMS_SUCCESSFUL;
}

rtems_status_code rtems_bdbuf_read(rtems_disk_device *dd, rtems_blkdev_bnum block,
                                   rtems_bdbuf_buffer **bd)
{
  return get_block(dd, block, true, bd);
}

rtems_status_code rtems_bdbuf_get(rtems_disk_device *dd, rtems_blkdev_bnum block,
                                  rtems_bdbuf_buffer **bd)
{
  return get_block(dd, block, false, bd);
}

static rtems_status_code put_block(rtems_bdbuf_buffer *bd, bool modified)
{
  int slot;
  if (bd == NULL)
    return RTEMS_INVALID_ID;
  for (slot = 0; slot < RAMDISK_MAX_BUFS && outstanding[slot] != bd; ++slot)
    ;
  if (slot == RAMDISK_MAX_BUFS)
    abort(); /* release of a buffer bdbuf never handed out: a use-after-release in RFS */
  if (modified) {
    rtems_disk_device *dd = bd->dd;
    size_t bs = dd->block_size;
    if ((size_t)(bd->block + 1) * bs <= dd->image_size)
      memcpy(dd->image + (size_t)bd->block * bs, bd->buffer, bs);
  }
  outstanding[slot] = NULL;
  free(bd->buffer);
  free(bd);
  return RTEMS_SUCCESSFUL;
}

rtems_status_code rtems_bdbuf_release(rtems_bdbuf_buffer *bd) { return put_block(bd, false); }
rtems_status_code rtems_bdbuf_release_modified(rtems_bdbuf_buffer *bd) { return put_block(bd, true); }
rtems_status_code rtems_bdbuf_syncdev(rtems_disk_device *dd) { (void)dd; return RTEMS_SUCCESSFUL; }

rtems_status_code rtems_bdbuf_set_block_size(rtems_disk_device *dd, uint32_t block_size, bool sync)
{
  (void)sync;
  return ramdisk_ioctl(dd, RTEMS_BLKIO_SETBLKSIZE, &block_size) == 0 ? RTEMS_SUCCESSFUL
                                                                    : RTEMS_INVALID_NUMBER;
}

void rtems_bdbuf_peek(rtems_disk_device *dd, rtems_blkdev_bnum block, uint32_t nr_blocks)
{
  (void)dd; (void)block; (void)nr_blocks; /* read-ahead hint */
}

const char *rtems_status_text(rtems_status_code sc) { return sc == RTEMS_SUCCESSFUL ? "successful" : "error"; }
