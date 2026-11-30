/* Fuzz Untar_FromGzChunk_Print() (cpukit/libmisc/untar/untar_tgz.c): the gzip chunk state
 * machine over the vendored zlib inflate, feeding the chunked tar parser
 * Untar_FromChunk_Print() (untar.c). The first input byte picks the chunk size so chunk
 * boundaries are explored; the rest is the .tar.gz stream. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <rtems/print.h>
#include <rtems/untar.h>

void untar_env_reset(void);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static unsigned char inflate_buf[1024];
  const rtems_printer *printer = NULL; /* reports go to the rtems_printf stub */
  Untar_GzChunkContext ctx;
  size_t chunk, off;

  if (size < 1)
    return 0;
  chunk = (size_t)data[0] * 4 + 1;
  data++;
  size--;
  untar_env_reset();
  if (Untar_GzChunkContext_Init(&ctx, inflate_buf, sizeof(inflate_buf)) != UNTAR_SUCCESSFUL)
    return 0;
  for (off = 0; off < size; off += chunk) {
    size_t n = size - off < chunk ? size - off : chunk;
    void *c = malloc(n);
    int r;
    memcpy(c, data + off, n);
    r = Untar_FromGzChunk_Print(&ctx, c, n, printer);
    free(c);
    if (r != UNTAR_SUCCESSFUL)
      break;
  }
  /* Release zlib state like a caller that stops early would. */
  inflateEnd(&ctx.strm);
  return 0;
}
