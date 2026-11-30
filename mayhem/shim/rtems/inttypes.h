/* Host shim for <rtems/inttypes.h>: the RTEMS header sizes these from newlib's types and
 * rejects glibc's; on a 64-bit Linux host ino_t/off_t/mode_t-ish values are 64/32 bit. */
#ifndef MAYHEM_SHIM_RTEMS_INTTYPES_H
#define MAYHEM_SHIM_RTEMS_INTTYPES_H
#include <inttypes.h>
#define PRIdino_t PRId64
#define PRIuino_t PRIu64
#define PRIxino_t PRIx64
#define PRIomode_t PRIo32
#define PRIooff_t PRIo64
#define PRIdoff_t PRId64
#define PRIdtime_t PRId64
#define PRIxblksize_t "lx"
#define PRIxblkcnt_t "lx"
#define PRIdrtems_blkdev_bnum PRId32
#endif
