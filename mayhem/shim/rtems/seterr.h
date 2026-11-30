/* Host shim for <rtems/seterr.h>. */
#ifndef MAYHEM_SHIM_RTEMS_SETERR_H
#define MAYHEM_SHIM_RTEMS_SETERR_H
#include <errno.h>
#define rtems_set_errno_and_return_minus_one(_error) \
  do { errno = (_error); return -1; } while (0)
#endif
