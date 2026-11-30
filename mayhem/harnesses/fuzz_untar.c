/* Fuzz Untar_FromMemory_Print() (cpukit/libmisc/untar/untar.c): POSIX tar header parsing,
 * checksums, path creation (Make_Path), symlinks, directories and file extraction.
 * File-system effects go to the in-memory table in untar_env.c. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <rtems/print.h>
#include <rtems/untar.h>

void untar_env_reset(void);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  const rtems_printer *printer = NULL; /* reports go to the rtems_printf stub */
  /* Untar_FromMemory_Print takes a mutable buffer; copy so ASan bounds are exact. */
  void *buf = malloc(size ? size : 1);
  memcpy(buf, data, size);
  untar_env_reset();
  Untar_FromMemory_Print(buf, size, printer);
  free(buf);
  return 0;
}
