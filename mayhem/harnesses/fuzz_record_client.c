/* Fuzz the trace record stream client (cpukit/libtrace/record/record-client.c): the parser
 * a host tool runs on the event stream a target sends over TCP — format/endianness/32-64-bit
 * header detection, per-CPU item reassembly, uptime and overflow handling. The first byte
 * picks the chunk size, so stream reassembly across reads is exercised. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <rtems/recordclient.h>

static uint64_t sink;

static rtems_record_client_status handler(uint64_t bt, uint32_t cpu, rtems_record_event event,
                                          uint64_t data, void *arg)
{
  (void)arg;
  sink += bt ^ cpu ^ event ^ data;
  return RTEMS_RECORD_CLIENT_SUCCESS;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  rtems_record_client_context ctx;
  size_t chunk, off;

  if (size < 1)
    return 0;
  chunk = (size_t)data[0] + 1;
  data++;
  size--;
  rtems_record_client_init(&ctx, handler, NULL);
  for (off = 0; off < size; off += chunk) {
    size_t n = size - off < chunk ? size - off : chunk;
    void *c = malloc(n);
    rtems_record_client_status st;
    memcpy(c, data + off, n);
    st = rtems_record_client_run(&ctx, c, n);
    free(c);
    if (st != RTEMS_RECORD_CLIENT_SUCCESS)
      break;
  }
  rtems_record_client_destroy(&ctx);
  return 0;
}
