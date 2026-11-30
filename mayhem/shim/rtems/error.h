/* Host shim for <rtems/error.h>: only rtems_status_text() is used by RFS. */
#ifndef MAYHEM_SHIM_RTEMS_ERROR_H
#define MAYHEM_SHIM_RTEMS_ERROR_H
#include <rtems/bdbuf.h>
const char *rtems_status_text(rtems_status_code sc);
#endif
