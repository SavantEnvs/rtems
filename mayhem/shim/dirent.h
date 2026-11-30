/* Host shim for <dirent.h> as newlib (RTEMS' libc) defines struct dirent: RFS fills in
 * d_namlen, which glibc's struct lacks. Only the RFS sources and harness include this
 * (nothing here calls opendir/readdir). Uses glibc's include guard so the two never mix. */
#ifndef _DIRENT_H
#define _DIRENT_H 1
#include <limits.h>
#include <sys/types.h>
struct dirent {
  ino_t d_ino;
  off_t d_off;
  unsigned short d_reclen;
  unsigned char d_type;
  unsigned short d_namlen;
  char d_name[NAME_MAX + 1];
};
#endif
