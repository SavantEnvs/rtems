/* Host shim for the subset of <rtems/bdbuf.h> (+ <rtems/diskdevs.h>) RFS uses with
 * RTEMS_RFS_USE_LIBBLOCK=1: a block-buffer cache over an in-memory disk image
 * (implemented in mayhem/shim/rfs_ramdisk.c). */
#ifndef MAYHEM_SHIM_RTEMS_BDBUF_H
#define MAYHEM_SHIM_RTEMS_BDBUF_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include <time.h>   /* time() and */
#include <unistd.h> /* close(), which <rtems.h> provides on a BSP */
#include <rtems/chain.h>

/* What <rtems.h> would bring in for RFS: RTEMS_FALL_THROUGH() and _Assert() (a no-op
 * without RTEMS_DEBUG, as in a production BSP build). */
#include <rtems/score/basedefs.h>
#include <rtems/score/assert.h>

typedef enum { RTEMS_SUCCESSFUL = 0, RTEMS_INVALID_ID = 4, RTEMS_INVALID_NUMBER = 10,
               RTEMS_IO_ERROR = 27 } rtems_status_code;
typedef uint32_t rtems_blkdev_bnum;

#define RTEMS_BLKIO_SETBLKSIZE 0x80044203ul

typedef struct rtems_disk_device rtems_disk_device;
struct rtems_disk_device {
  rtems_blkdev_bnum size;          /* media blocks */
  uint32_t media_block_size;
  uint32_t block_size;             /* current buffer block size */
  int (*ioctl)(rtems_disk_device *dd, unsigned long req, void *argp);
  unsigned char *image;
  size_t image_size;
  int held;                        /* buffers currently handed out */
};

typedef struct rtems_bdbuf_buffer {
  rtems_chain_node link;           /* must be first: RFS casts chain nodes to buffers */
  rtems_disk_device *dd;
  rtems_blkdev_bnum block;
  unsigned char *buffer;
  void *user;
  int references;                  /* RFS's per-buffer handle count */
} rtems_bdbuf_buffer;

rtems_status_code rtems_bdbuf_read(rtems_disk_device *dd, rtems_blkdev_bnum block,
                                   rtems_bdbuf_buffer **bd);
rtems_status_code rtems_bdbuf_get(rtems_disk_device *dd, rtems_blkdev_bnum block,
                                  rtems_bdbuf_buffer **bd);
rtems_status_code rtems_bdbuf_release(rtems_bdbuf_buffer *bd);
rtems_status_code rtems_bdbuf_release_modified(rtems_bdbuf_buffer *bd);
rtems_status_code rtems_bdbuf_syncdev(rtems_disk_device *dd);
rtems_status_code rtems_bdbuf_set_block_size(rtems_disk_device *dd, uint32_t block_size, bool sync);
void rtems_bdbuf_peek(rtems_disk_device *dd, rtems_blkdev_bnum block, uint32_t nr_blocks);
int rtems_disk_fd_get_disk_device(int fd, rtems_disk_device **dd);
#endif
