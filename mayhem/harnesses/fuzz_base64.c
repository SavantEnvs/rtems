/* Fuzz the streaming base64/base64url decoder (cpukit/base64/base64-decode.c). The first
 * byte sizes the target buffer (0..255) so the overflow handling is reached. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <rtems/base64.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  Base64_Decode_control ctl;
  uint8_t *out;
  size_t out_size;

  if (size < 1)
    return 0;
  out_size = data[0];
  data++;
  size--;
  /* Exact-size heap buffer: any write past target_end is an ASan report. */
  out = malloc(out_size ? out_size : 1);
  _Base64_Decode_initialize(&ctl, out, out_size);
  for (size_t i = 0; i < size; ++i) {
    Base64_Decode_status st = _Base64_Decode(&ctl, (char)data[i]);
    if (st != BASE64_DECODE_SUCCESS)
      break;
  }
  free(out);
  return 0;
}
