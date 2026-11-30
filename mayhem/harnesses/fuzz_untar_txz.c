/* Fuzz Untar_FromXzChunk_Print() (cpukit/libmisc/untar/untar_txz.c): the vendored
 * xz-embedded decoder (stream/block headers, LZMA2) feeding the chunked tar parser. The
 * first input byte picks the chunk size; the rest is the .tar.xz stream. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <rtems/print.h>
#include <rtems/untar.h>

void untar_env_reset(void);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static unsigned char out_buf[1024];
  const rtems_printer *printer = NULL; /* reports go to the rtems_printf stub */
  Untar_XzChunkContext ctx;
  size_t chunk, off;

  if (size < 1)
    return 0;
  chunk = (size_t)data[0] * 4 + 1;
  data++;
  size--;
  untar_env_reset();
  /* XZ_DYNALLOC with a 1 MiB dictionary cap, as an embedded caller would configure. */
  if (Untar_XzChunkContext_Init(&ctx, XZ_DYNALLOC, 1u << 20, out_buf, sizeof(out_buf)) !=
      UNTAR_SUCCESSFUL)
    return 0;
  for (off = 0; off < size; off += chunk) {
    size_t n = size - off < chunk ? size - off : chunk;
    void *c = malloc(n);
    int r;
    memcpy(c, data + off, n);
    r = Untar_FromXzChunk_Print(&ctx, c, n, printer);
    free(c);
    if (r != UNTAR_SUCCESSFUL)
      break;
  }
  if (ctx.strm != NULL)
    xz_dec_end(ctx.strm);
  return 0;
}
