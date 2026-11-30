/* Fuzz the libfdt read API (cpukit/dtc/libfdt) on a device tree blob, as a BSP does with the
 * boot-loader-provided DTB: fdt_check_header() validation, then a walk over every node and
 * property plus path, phandle, compatible, string-list and memory-reservation lookups. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libfdt.h>

static volatile uint32_t sink;

static void walk(const void *fdt)
{
  char path[256];
  int depth = 0;
  int node;

  for (int i = 0, n = fdt_num_mem_rsv(fdt); i < n && i < 64; ++i) {
    uint64_t addr, sz;
    if (fdt_get_mem_rsv(fdt, i, &addr, &sz) == 0)
      sink += (uint32_t)(addr ^ sz);
  }
  for (node = 0; node >= 0 && depth >= 0; node = fdt_next_node(fdt, node, &depth)) {
    int len, prop;
    const char *name = fdt_get_name(fdt, node, &len);
    if (name != NULL && len > 0)
      sink += (unsigned char)name[0];
    if (fdt_get_path(fdt, node, path, sizeof(path)) == 0)
      sink += fdt_path_offset(fdt, path);
    sink += fdt_get_phandle(fdt, node);
    sink += fdt_parent_offset(fdt, node);
    sink += fdt_address_cells(fdt, node) + fdt_size_cells(fdt, node);
    sink += fdt_stringlist_count(fdt, node, "compatible");
    fdt_for_each_property_offset(prop, fdt, node) {
      const char *pname;
      const void *val = fdt_getprop_by_offset(fdt, prop, &pname, &len);
      if (val != NULL && len > 0)
        sink += ((const uint8_t *)val)[len - 1];
      if (pname != NULL) {
        const void *v2 = fdt_getprop(fdt, node, pname, &len);
        if (v2 != NULL && len > 0)
          sink += ((const uint8_t *)v2)[0];
      }
    }
  }
  sink += fdt_path_offset(fdt, "/chosen");
  sink += fdt_path_offset(fdt, "/aliases");
  sink += fdt_path_offset(fdt, "serial0");
  sink += fdt_node_offset_by_compatible(fdt, -1, "simple-bus");
  sink += fdt_node_offset_by_phandle(fdt, 1);
  {
    int len;
    const char *s = fdt_get_alias(fdt, "serial0");
    if (s != NULL)
      sink += (unsigned char)s[0];
    s = fdt_stringlist_get(fdt, 0, "compatible", 0, &len);
    if (s != NULL)
      sink += (unsigned char)s[0];
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  void *fdt;
  if (size > (1u << 20))
    return -1;
  /* libfdt requires an 8-byte aligned blob; malloc'd copy gives that and exact bounds. */
  fdt = malloc(size ? size : 1);
  memcpy(fdt, data, size);
  /* libfdt contract (libfdt.h): the read API may be used on a blob that passed
   * fdt_check_header() and whose whole fdt_totalsize() bytes are in the buffer. */
  if (size >= sizeof(struct fdt_header) && fdt_check_header(fdt) == 0 &&
      fdt_totalsize(fdt) <= size)
    walk(fdt);
  free(fdt);
  return 0;
}
