/* Host shim for <rtems.h> as the dosfs FAT layer (fat.c, fat_file.c, fat_fat_operations.c)
 * uses it: status codes and the block-buffer API (rtems/bdbuf.h shim), nothing else. */
#ifndef MAYHEM_SHIM_RTEMS_H
#define MAYHEM_SHIM_RTEMS_H
#include <errno.h>
#include <rtems/bdbuf.h>
#endif
