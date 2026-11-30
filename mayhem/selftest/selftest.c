/*
 * Known-answer tests for the cpukit/contrib code the fuzz targets cover, built by
 * mayhem/build.sh with normal flags and run by mayhem/test.sh. RTEMS' own testsuites only run
 * on a BSP, so these re-create their checks on the host: decoded bytes, extracted tar entries,
 * record events, device tree properties and FAT/RFS file contents must match exactly.
 *
 *   selftest            run the tests; one "PASS <name>"/"FAIL <name>" line each
 *   selftest --seeds D  also write the seed inputs used under mayhem/<target>/testsuite to D
 */
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <libfdt.h>
#include <rtems/base64.h>
#include <rtems/print.h>
#include <rtems/recordclient.h>
#include <rtems/untar.h>
#include <zlib.h>
#include "ff.h"
#include "diskio.h"
#include <rtems/rtems-rfs-format.h>
#include <rtems/rfs/rtems-rfs-dir.h>
#include <rtems/rfs/rtems-rfs-file-system.h>
#include <rtems/rfs/rtems-rfs-file.h>
#include <rtems/rfs/rtems-rfs-inode.h>
#include <rtems/rfs/rtems-rfs-link.h>
#include "fat.h"
#include "fat_file.h"

void untar_env_reset(void);
int untar_env_count(void);
extern unsigned long untar_env_bytes;
void rfs_ramdisk_attach(unsigned char *image, size_t size, uint32_t media_block_size);

static int passed, failed;
static const char *seed_dir;

static void check(const char *name, int ok)
{
  printf("%s %s\n", ok ? "PASS" : "FAIL", name);
  if (ok)
    ++passed;
  else
    ++failed;
}

static void write_seed(const char *name, uint8_t prefix, int use_prefix, const void *p, size_t n)
{
  char path[512];
  FILE *f;
  if (seed_dir == NULL)
    return;
  snprintf(path, sizeof(path), "%s/%s", seed_dir, name);
  f = fopen(path, "wb");
  if (f == NULL)
    return;
  if (use_prefix)
    fputc(prefix, f);
  fwrite(p, 1, n, f);
  fclose(f);
}

/* ---- base64 ---- */
static int b64_decode(const char *in, uint8_t *out, size_t cap, size_t *len)
{
  Base64_Decode_control c;
  _Base64_Decode_initialize(&c, out, cap);
  for (; *in; ++in)
    if (_Base64_Decode(&c, *in) != BASE64_DECODE_SUCCESS)
      return -1;
  *len = (size_t)(c.target - out);
  return 0;
}

static void test_base64(void)
{
  uint8_t out[64];
  size_t len = 0;
  check("base64_decode_text", b64_decode("SGVsbG8sIFJURU1TIQ==", out, sizeof(out), &len) == 0 &&
                                  len == 13 && memcmp(out, "Hello, RTEMS!", 13) == 0);
  check("base64url_decode", b64_decode("-_8", out, sizeof(out), &len) == 0 && len == 2 &&
                                out[0] == 0xfb && out[1] == 0xff);
  check("base64_invalid_char", b64_decode("ab$c", out, sizeof(out), &len) != 0);
  {
    Base64_Decode_control c;
    Base64_Decode_status st = BASE64_DECODE_SUCCESS;
    const char *s = "QUJDREVG"; /* "ABCDEF" into a 4-byte buffer */
    _Base64_Decode_initialize(&c, out, 4);
    for (; *s && st == BASE64_DECODE_SUCCESS; ++s)
      st = _Base64_Decode(&c, *s);
    check("base64_overflow", st == BASE64_DECODE_OVERFLOW && memcmp(out, "ABCD", 4) == 0);
  }
  write_seed("hello.b64", 64, 1, "SGVsbG8sIFJURU1TIQ==", 20);
}

/* ---- tar ---- */
static void tar_header(uint8_t *h, const char *name, char type, size_t size, const char *link)
{
  unsigned sum = 0;
  memset(h, 0, 512);
  strcpy((char *)h, name);
  strcpy((char *)h + 100, type == '5' ? "0000755" : "0000644");
  strcpy((char *)h + 108, "0000000");
  strcpy((char *)h + 116, "0000000");
  snprintf((char *)h + 124, 12, "%011o", (unsigned)size);
  strcpy((char *)h + 136, "14000000000");
  h[156] = (uint8_t)type;
  if (link)
    strcpy((char *)h + 157, link);
  memcpy(h + 257, "ustar  ", 8);
  memset(h + 148, ' ', 8);
  for (int i = 0; i < 512; ++i)
    sum += h[i];
  snprintf((char *)h + 148, 8, "%06o", sum);
}

static size_t make_tar(uint8_t *t)
{
  memset(t, 0, 512 * 6);
  tar_header(t, "d/", '5', 0, NULL);
  tar_header(t + 512, "d/f.txt", '0', 3, NULL);
  memcpy(t + 1024, "abc", 3);
  tar_header(t + 1536, "d/l", '2', 0, "f.txt");
  return 512 * 6; /* + two zero blocks */
}

static void test_untar(void)
{
  static uint8_t tar[512 * 6], copy[512 * 6], gz[4096];
  const rtems_printer *pr = NULL;
  size_t n = make_tar(tar);
  int r;

  memcpy(copy, tar, n);
  untar_env_reset();
  r = Untar_FromMemory_Print(copy, n, pr);
  check("untar_memory_entries", r == UNTAR_SUCCESSFUL && untar_env_count() == 3 &&
                                    untar_env_bytes == 'a' + 'b' + 'c');
  write_seed("hello.tar", 0, 0, tar, n);

  memcpy(copy, tar, n);
  copy[148] ^= 1; /* corrupt the first checksum */
  untar_env_reset();
  r = Untar_FromMemory_Print(copy, n, pr);
  check("untar_bad_checksum", r == UNTAR_INVALID_CHECKSUM && untar_env_count() == 0);

  /* gzip the archive with zlib, then extract it through the chunked tgz path */
  {
    z_stream z;
    size_t gzlen;
    Untar_GzChunkContext ctx;
    static unsigned char ibuf[512];
    memset(&z, 0, sizeof(z));
    deflateInit2(&z, 9, Z_DEFLATED, 31, 8, Z_DEFAULT_STRATEGY);
    z.next_in = tar;
    z.avail_in = (uInt)n;
    z.next_out = gz;
    z.avail_out = sizeof(gz);
    deflate(&z, Z_FINISH);
    gzlen = sizeof(gz) - z.avail_out;
    deflateEnd(&z);
    untar_env_reset();
    r = Untar_GzChunkContext_Init(&ctx, ibuf, sizeof(ibuf));
    for (size_t off = 0; r == UNTAR_SUCCESSFUL && off < gzlen; off += 7)
      r = Untar_FromGzChunk_Print(&ctx, gz + off, gzlen - off < 7 ? gzlen - off : 7, pr);
    check("untar_tgz_entries", r == UNTAR_SUCCESSFUL && untar_env_count() == 3 &&
                                   untar_env_bytes == 'a' + 'b' + 'c');
    write_seed("hello.tgz", 7, 1, gz, gzlen);
  }
}

static void test_untar_txz(const char *fixture)
{
  static uint8_t xz[8192], obuf[1024];
  const rtems_printer *pr = NULL;
  Untar_XzChunkContext ctx;
  FILE *f = fopen(fixture, "rb");
  size_t n = 0;
  int r;
  if (f != NULL) {
    fgetc(f); /* the fuzz seed's chunk-size byte */
    n = fread(xz, 1, sizeof(xz), f);
    fclose(f);
  }
  untar_env_reset();
  r = Untar_XzChunkContext_Init(&ctx, XZ_DYNALLOC, 1u << 20, obuf, sizeof(obuf));
  for (size_t off = 0; r == UNTAR_SUCCESSFUL && off < n; off += 13)
    r = Untar_FromXzChunk_Print(&ctx, xz + off, n - off < 13 ? n - off : 13, pr);
  printf("  txz fixture: %zu bytes, status %d, %d entries\n", n, r, untar_env_count());
  /* the call after the end of the xz stream reports UNTAR_FAIL; the entries are what count */
  check("untar_txz_entries", n > 0 && untar_env_count() == 3 &&
                                 untar_env_bytes == 'a' + 'b' + 'c');
}

/* ---- record client ---- */
static uint64_t rec_user_data;
static int rec_user_seen, rec_events;
static rtems_record_client_status rec_handler(uint64_t bt, uint32_t cpu, rtems_record_event ev,
                                              uint64_t data, void *arg)
{
  (void)bt;
  (void)arg;
  ++rec_events;
  if (ev == RTEMS_RECORD_USER_0 && cpu == 0) {
    rec_user_seen++;
    rec_user_data = data;
  }
  return RTEMS_RECORD_CLIENT_SUCCESS;
}

static void test_record(void)
{
  struct {
    uint32_t header[2];
    rtems_record_item_64 items[7];
  } s;
  rtems_record_client_context ctx;
  rtems_record_client_status st;
  memset(&s, 0, sizeof(s));
  s.header[0] = RTEMS_RECORD_FORMAT_LE_64;
  s.header[1] = RTEMS_RECORD_MAGIC;
  s.items[0].event = RTEMS_RECORD_TIME_EVENT(0, RTEMS_RECORD_PROCESSOR_MAXIMUM);
  s.items[0].data = 0;
  /* A well-formed stream announces the per-CPU ring size before any held-back event;
   * without it record-client.c's hold_back() writes into a 0-byte realloc. */
  s.items[1].event = RTEMS_RECORD_TIME_EVENT(0, RTEMS_RECORD_PER_CPU_COUNT);
  s.items[1].data = 16;
  s.items[2].event = RTEMS_RECORD_TIME_EVENT(0, RTEMS_RECORD_FREQUENCY);
  s.items[2].data = 1000000;
  s.items[3].event = RTEMS_RECORD_TIME_EVENT(0, RTEMS_RECORD_PROCESSOR);
  s.items[3].data = 0;
  s.items[4].event = RTEMS_RECORD_TIME_EVENT(10, RTEMS_RECORD_UPTIME_LOW);
  s.items[4].data = 5;
  s.items[5].event = RTEMS_RECORD_TIME_EVENT(10, RTEMS_RECORD_UPTIME_HIGH);
  s.items[5].data = 0;
  s.items[6].event = RTEMS_RECORD_TIME_EVENT(20, RTEMS_RECORD_USER_0);
  s.items[6].data = 0x1234;
  rtems_record_client_init(&ctx, rec_handler, NULL);
  st = RTEMS_RECORD_CLIENT_SUCCESS;
  for (size_t off = 0; st == RTEMS_RECORD_CLIENT_SUCCESS && off < sizeof(s); off += 5)
    st = rtems_record_client_run(&ctx, (const char *)&s + off,
                                 sizeof(s) - off < 5 ? sizeof(s) - off : 5);
  rtems_record_client_destroy(&ctx);
  check("record_user_event", st == RTEMS_RECORD_CLIENT_SUCCESS && rec_user_seen == 1 &&
                                 rec_user_data == 0x1234);
  write_seed("stream_le64.rec", 4, 1, &s, sizeof(s));

  s.header[1] ^= 1;
  rtems_record_client_init(&ctx, rec_handler, NULL);
  st = rtems_record_client_run(&ctx, &s, sizeof(s));
  rtems_record_client_destroy(&ctx);
  check("record_bad_magic", st == RTEMS_RECORD_CLIENT_ERROR_INVALID_MAGIC);
}

/* An SMP stream in each of the four wire formats: two CPUs, events held back until the
 * uptime arrives, PER_CPU_OVERFLOW on both CPUs, a time adjustment (the second uptime is
 * earlier) and CPU 1 never getting an uptime, so rtems_record_client_destroy() falls back to
 * the best-effort uptime. Each format must decode to the same events. */
static int smp_user0, smp_user1, smp_unreliable, smp_adjust, smp_version;
static uint64_t smp_sum;
static rtems_record_client_status smp_handler(uint64_t bt, uint32_t cpu, rtems_record_event ev,
                                              uint64_t data, void *arg)
{
  (void)bt;
  (void)arg;
  if (ev == RTEMS_RECORD_USER_0 && cpu == 0) {
    ++smp_user0;
    smp_sum += data;
  } else if (ev == RTEMS_RECORD_USER_1 && cpu == 1) {
    ++smp_user1;
    smp_sum += data << 8;
  } else if (ev == RTEMS_RECORD_UNRELIABLE_TIME && cpu == 1) {
    ++smp_unreliable;
  } else if (ev == RTEMS_RECORD_TIME_ADJUSTMENT) {
    ++smp_adjust;
  } else if (ev == RTEMS_RECORD_VERSION && data == RTEMS_RECORD_THE_VERSION) {
    ++smp_version;
  }
  return RTEMS_RECORD_CLIENT_SUCCESS;
}

static void put32(uint8_t **p, uint32_t v, int be)
{
  for (int i = 0; i < 4; ++i)
    *(*p)++ = (uint8_t)(v >> (be ? 24 - 8 * i : 8 * i));
}

static void test_record_formats(void)
{
  static const struct { uint32_t time, event; uint64_t data; } ev[] = {
    {0, RTEMS_RECORD_PROCESSOR_MAXIMUM, 1},
    {0, RTEMS_RECORD_PER_CPU_COUNT, 16},
    {0, RTEMS_RECORD_FREQUENCY, 1000000},
    {0, RTEMS_RECORD_VERSION, RTEMS_RECORD_THE_VERSION},
    {0, RTEMS_RECORD_PROCESSOR, 0},
    {5, RTEMS_RECORD_USER_0, 0x11},
    {10, RTEMS_RECORD_UPTIME_LOW, 50000},
    {10, RTEMS_RECORD_UPTIME_HIGH, 0},
    {20, RTEMS_RECORD_USER_0, 0x22},
    {0, RTEMS_RECORD_PROCESSOR, 1},
    {3, RTEMS_RECORD_USER_1, 0x7},
    {4, RTEMS_RECORD_PER_CPU_OVERFLOW, 3},
    {6, RTEMS_RECORD_USER_1, 0x8},
    {0, RTEMS_RECORD_PROCESSOR, 0},
    {30, RTEMS_RECORD_PER_CPU_OVERFLOW, 2},
    {31, RTEMS_RECORD_USER_0, 0x33},
    {40, RTEMS_RECORD_UPTIME_LOW, 1},
    {40, RTEMS_RECORD_UPTIME_HIGH, 0},
    {41, RTEMS_RECORD_USER_0, 0x44},
  };
  static const struct { const char *name; uint32_t format; int be, wide; uint8_t chunk; } fmt[] = {
    {"stream_smp_le32.rec", RTEMS_RECORD_FORMAT_LE_32, 0, 0, 2},
    {"stream_smp_le64.rec", RTEMS_RECORD_FORMAT_LE_64, 0, 1, 11},
    {"stream_smp_be32.rec", RTEMS_RECORD_FORMAT_BE_32, 1, 0, 7},
    {"stream_smp_be64.rec", RTEMS_RECORD_FORMAT_BE_64, 1, 1, 255},
  };
  for (size_t f = 0; f < sizeof(fmt) / sizeof(fmt[0]); ++f) {
    uint8_t buf[8 + sizeof(ev) / sizeof(ev[0]) * 12], *p = buf;
    rtems_record_client_context ctx;
    rtems_record_client_status st = RTEMS_RECORD_CLIENT_SUCCESS;
    size_t n, chunk = (size_t)fmt[f].chunk + 1;
    char name[64];
    /* The format word is endian-neutral; the magic follows the stream's byte order. */
    put32(&p, fmt[f].format, 0);
    put32(&p, RTEMS_RECORD_MAGIC, fmt[f].be);
    for (size_t i = 0; i < sizeof(ev) / sizeof(ev[0]); ++i) {
      put32(&p, RTEMS_RECORD_TIME_EVENT(ev[i].time, ev[i].event), fmt[f].be);
      if (!fmt[f].wide) {
        put32(&p, (uint32_t)ev[i].data, fmt[f].be);
      } else {
        /* rtems_record_item_64 is packed: 4-byte event, then 8-byte data */
        put32(&p, (uint32_t)(ev[i].data >> (fmt[f].be ? 32 : 0)), fmt[f].be);
        put32(&p, (uint32_t)(ev[i].data >> (fmt[f].be ? 0 : 32)), fmt[f].be);
      }
    }
    n = (size_t)(p - buf);
    smp_user0 = smp_user1 = smp_unreliable = smp_adjust = smp_version = 0;
    smp_sum = 0;
    rtems_record_client_init(&ctx, smp_handler, NULL);
    for (size_t off = 0; st == RTEMS_RECORD_CLIENT_SUCCESS && off < n; off += chunk)
      st = rtems_record_client_run(&ctx, buf + off, n - off < chunk ? n - off : chunk);
    rtems_record_client_destroy(&ctx);
    snprintf(name, sizeof(name), "record_%s", fmt[f].name + 7);
    name[strlen(name) - 4] = '\0';
    check(name, st == RTEMS_RECORD_CLIENT_SUCCESS && smp_user0 == 4 && smp_user1 == 2 &&
                    smp_unreliable == 1 && smp_adjust >= 1 && smp_version == 1 &&
                    smp_sum == 0x11 + 0x22 + 0x33 + 0x44 + ((uint64_t)(0x7 + 0x8) << 8));
    write_seed(fmt[f].name, fmt[f].chunk, 1, buf, n);
  }
}

/* ---- libfdt ---- */
static void test_fdt(void)
{
  static uint64_t buf[512];
  int soc, uart, len, ok = 1;
  const char *compat;
  if (fdt_create_empty_tree(buf, sizeof(buf)) != 0)
    ok = 0;
  soc = fdt_add_subnode(buf, 0, "soc");
  uart = soc >= 0 ? fdt_add_subnode(buf, soc, "uart@1000") : -1;
  if (uart < 0 || fdt_setprop_string(buf, uart, "compatible", "ns16550a") != 0 ||
      fdt_setprop_u32(buf, uart, "reg", 0x1000) != 0 ||
      fdt_setprop_string(buf, 0, "model", "mayhem-board") != 0)
    ok = 0;
  fdt_pack(buf);
  ok = ok && fdt_check_header(buf) == 0;
  uart = fdt_path_offset(buf, "/soc/uart@1000");
  compat = uart >= 0 ? fdt_getprop(buf, uart, "compatible", &len) : NULL;
  check("fdt_build_and_lookup",
        ok && compat != NULL && len == 9 && strcmp(compat, "ns16550a") == 0 &&
            fdt32_to_cpu(*(const fdt32_t *)fdt_getprop(buf, uart, "reg", &len)) == 0x1000 &&
            fdt_node_offset_by_compatible(buf, -1, "ns16550a") == uart);
  write_seed("board.dtb", 0, 0, buf, fdt_totalsize(buf));
  ((uint8_t *)buf)[0] ^= 0xff;
  check("fdt_reject_bad_magic", fdt_check_header(buf) == -FDT_ERR_BADMAGIC);
}

/* ---- FatFs over a RAM disk (FAT12 image built here) ---- */
/* 128 sectors: FatFs only accepts a FAT12 VBR without a FAT32 tag from 128 sectors up */
#define FAT_SECTORS 128
static uint8_t fat_img[FAT_SECTORS * 512];
DSTATUS disk_initialize(BYTE pdrv) { return pdrv ? STA_NOINIT : 0; }
DSTATUS disk_status(BYTE pdrv) { return pdrv ? STA_NOINIT : 0; }
DRESULT disk_read(BYTE pdrv, BYTE *b, LBA_t s, UINT c)
{
  if (pdrv || s + c > FAT_SECTORS) return RES_PARERR;
  memcpy(b, fat_img + s * 512, c * 512);
  return RES_OK;
}
DRESULT disk_write(BYTE pdrv, const BYTE *b, LBA_t s, UINT c)
{
  if (pdrv || s + c > FAT_SECTORS) return RES_PARERR;
  memcpy(fat_img + s * 512, b, c * 512);
  return RES_OK;
}
DRESULT disk_ioctl(BYTE pdrv, BYTE cmd, void *b)
{
  if (pdrv) return RES_PARERR;
  if (cmd == GET_SECTOR_COUNT) { *(LBA_t *)b = FAT_SECTORS; return RES_OK; }
  if (cmd == GET_SECTOR_SIZE) { *(WORD *)b = 512; return RES_OK; }
  if (cmd == GET_BLOCK_SIZE) { *(DWORD *)b = 1; return RES_OK; }
  return cmd == CTRL_SYNC ? RES_OK : RES_PARERR;
}
DWORD get_fattime(void) { return ((DWORD)(2025 - 1980) << 25) | (1u << 21) | (1u << 16); }

static void make_fat12(void)
{
  uint8_t *b = fat_img;
  memset(fat_img, 0, sizeof(fat_img));
  b[0] = 0xEB; b[1] = 0x3C; b[2] = 0x90;
  memcpy(b + 3, "MAYHEM  ", 8);
  b[11] = 0x00; b[12] = 0x02;       /* 512 bytes/sector */
  b[13] = 1;                        /* sectors/cluster */
  b[14] = 1;                        /* reserved sectors */
  b[16] = 2;                        /* FATs */
  b[17] = 16;                       /* root entries */
  b[19] = FAT_SECTORS;              /* total sectors */
  b[21] = 0xF8;
  b[22] = 1;                        /* sectors/FAT */
  b[38] = 0x29;
  memcpy(b + 43, "NO NAME    ", 11);
  memcpy(b + 54, "FAT12   ", 8);
  b[510] = 0x55; b[511] = 0xAA;
  for (int f = 0; f < 2; ++f) {     /* FAT: media, EOC, cluster 2 = EOC */
    uint8_t *fat = fat_img + (1 + f) * 512;
    fat[0] = 0xF8; fat[1] = 0xFF; fat[2] = 0xFF; fat[3] = 0xFF; fat[4] = 0x0F;
  }
  {
    uint8_t *de = fat_img + 3 * 512; /* root directory */
    memcpy(de, "HELLO   TXT", 11);
    de[11] = 0x20;
    de[26] = 2;                     /* first cluster */
    de[28] = 11;                    /* size */
  }
  memcpy(fat_img + 4 * 512, "hello fatfs", 11); /* cluster 2 */
}

static void test_fatfs(void)
{
  FATFS fs;
  FIL f;
  DIR d;
  FILINFO fi;
  char buf[32] = { 0 };
  UINT br = 0;
  DWORD nfree = 0;
  FATFS *pfs;
  int ok;
  make_fat12();
  write_seed("fat12.img", 0, 0, fat_img, sizeof(fat_img));
  memset(&fs, 0, sizeof(fs));
  ok = f_mount(&fs, "", 1) == FR_OK;
  ok = ok && f_open(&f, "/HELLO.TXT", FA_READ) == FR_OK;
  ok = ok && f_read(&f, buf, sizeof(buf), &br) == FR_OK;
  if (ok) f_close(&f);
  check("fatfs_read_file", ok && br == 11 && memcmp(buf, "hello fatfs", 11) == 0);
  ok = f_opendir(&d, "/") == FR_OK && f_readdir(&d, &fi) == FR_OK;
  check("fatfs_readdir", ok && strcmp(fi.fname, "HELLO.TXT") == 0 && fi.fsize == 11);
  if (ok) f_closedir(&d);
  /* 124 data clusters (sectors 4..127), one used */
  check("fatfs_getfree", f_getfree("", &nfree, &pfs) == FR_OK && nfree == 123);
  f_mount(NULL, "", 0);

  /* The same volume through RTEMS' own dosfs FAT layer */
  {
    static fat_fs_info_t dfs;
    static unsigned char copy[FAT_SECTORS * 512];
    fat_dir_pos_t pos;
    fat_file_fd_t *fd;
    uint8_t data[16] = { 0 };
    ssize_t n = -1;
    memcpy(copy, fat_img, sizeof(copy));
    rfs_ramdisk_attach(copy, sizeof(copy), 512);
    memset(&dfs, 0, sizeof(dfs));
    ok = fat_init_volume_info(&dfs, "/dev/ram") == RC_OK;
    check("dosfs_volume_info", ok && dfs.vol.type == FAT_FAT12 && dfs.vol.bpc == 512 &&
                                   dfs.vol.rdir_size == 16 * 32 && dfs.vol.data_cls == 124);
    if (ok) {
      fat_dir_pos_init(&pos);
      pos.sname.cln = 1;
      if (fat_file_open(&dfs, &pos, &fd) == RC_OK) {
        fd->fat_file_type = FAT_FILE;
        fd->size_limit = 0x200000;
        fd->cln = 2;
        fd->map.file_cln = 0;
        fd->map.disk_cln = 2;
        fd->fat_file_size = 11;
        n = fat_file_read(&dfs, fd, 0, 11, data);
        fat_file_close(&dfs, fd);
      }
      fat_shutdown_drive(&dfs);
    }
    check("dosfs_read_cluster", n == 11 && memcmp(data, "hello fatfs", 11) == 0);
    rfs_ramdisk_attach(NULL, 0, 512);
  }

  fat_img[510] = 0;   /* no boot signature and a bad sector size: not a FAT VBR */
  fat_img[12] = 3;
  memset(&fs, 0, sizeof(fs));
  check("fatfs_reject_bad_vbr", f_mount(&fs, "", 1) == FR_NO_FILESYSTEM);
}

/* ---- RFS: format, write a file, reopen and read it back ---- */
static void test_rfs(void)
{
  static unsigned char img[64 * 1024];
  rtems_rfs_format_config cfg;
  rtems_rfs_file_system *fs;
  rtems_rfs_ino ino = 0, found = 0;
  rtems_rfs_file_handle *fh;
  rtems_rfs_inode_handle root;
  static const char text[] = "hello rfs";
  char back[32] = { 0 };
  size_t avail = 0;
  uint32_t off;
  int ok;

  memset(img, 0, sizeof(img));
  rfs_ramdisk_attach(img, sizeof(img), 512);
  memset(&cfg, 0, sizeof(cfg));
  cfg.block_size = 512;
  cfg.max_name_length = 64;
  ok = rtems_rfs_format("/dev/ram", &cfg) == 0;
  check("rfs_format", ok);

  ok = ok && rtems_rfs_fs_open("/dev/ram", NULL, 0, RTEMS_RFS_FS_MAX_HELD_BUFFERS, &fs) == 0;
  if (ok) {
    ok = rtems_rfs_inode_create(fs, RTEMS_RFS_ROOT_INO, "hello.txt", 9, S_IFREG | 0644, 1, 0,
                                0, &ino) == 0;
    ok = ok && rtems_rfs_file_open(fs, ino, O_RDWR, &fh) == 0;
    if (ok) {
      ok = rtems_rfs_file_io_start(fh, &avail, false) == 0 && avail >= sizeof(text) - 1;
      if (ok) {
        memcpy(rtems_rfs_file_data(fh), text, sizeof(text) - 1);
        ok = rtems_rfs_file_io_end(fh, sizeof(text) - 1, false) == 0;
      }
      rtems_rfs_file_close(fs, fh);
    }
    rtems_rfs_fs_close(fs);
  }
  check("rfs_create_write", ok);
  {
    /* seed: flags byte (held buffers 5), image trimmed to the used part */
    write_seed("hello.rfs", 0x40, 1, img, sizeof(img));
  }

  avail = 0;
  rfs_ramdisk_attach(img, sizeof(img), 512);
  ok = ok && rtems_rfs_fs_open("/dev/ram", NULL, 0, RTEMS_RFS_FS_MAX_HELD_BUFFERS, &fs) == 0;
  if (ok) {
    ok = rtems_rfs_inode_open(fs, RTEMS_RFS_ROOT_INO, &root, true) == 0;
    ok = ok && rtems_rfs_dir_lookup_ino(fs, &root, "hello.txt", 9, &found, &off) == 0;
    if (ok)
      rtems_rfs_inode_close(fs, &root);
    ok = ok && found == ino && rtems_rfs_file_open(fs, found, O_RDONLY, &fh) == 0;
    if (ok) {
      ok = rtems_rfs_file_io_start(fh, &avail, true) == 0;
      if (ok && avail <= sizeof(back))
        memcpy(back, rtems_rfs_file_data(fh), avail);
      rtems_rfs_file_io_end(fh, 0, true);
      rtems_rfs_file_close(fs, fh);
    }
    rtems_rfs_fs_close(fs);
  }
  check("rfs_reopen_read", ok && avail == sizeof(text) - 1 && memcmp(back, text, avail) == 0);

  img[0] ^= 0xff; /* break the superblock magic */
  rfs_ramdisk_attach(img, sizeof(img), 512);
  check("rfs_reject_bad_magic",
        rtems_rfs_fs_open("/dev/ram", NULL, 0, RTEMS_RFS_FS_MAX_HELD_BUFFERS, &fs) != 0);
  rfs_ramdisk_attach(NULL, 0, 512);
}

/* A populated RFS image: a nested directory, enough root entries to need a second directory
 * block, a file larger than the 5 direct block pointers (so it goes through an indirect map
 * block) and a symlink. Everything is read back by path after a re-open. */
static int rfs_write_file(rtems_rfs_file_system *fs, rtems_rfs_ino parent, const char *name,
                          size_t size, char fill, rtems_rfs_ino *ino)
{
  rtems_rfs_file_handle *fh;
  size_t done = 0;
  if (rtems_rfs_inode_create(fs, parent, name, strlen(name), S_IFREG | 0644, 1, 0, 0, ino) != 0 ||
      rtems_rfs_file_open(fs, *ino, O_RDWR, &fh) != 0)
    return 0;
  while (done < size) {
    size_t avail;
    if (rtems_rfs_file_io_start(fh, &avail, false) != 0 || avail == 0)
      break;
    if (avail > size - done)
      avail = size - done;
    memset(rtems_rfs_file_data(fh), fill, avail);
    if (rtems_rfs_file_io_end(fh, avail, false) != 0)
      break;
    done += avail;
  }
  rtems_rfs_file_close(fs, fh);
  return done == size;
}

static size_t rfs_read_file(rtems_rfs_file_system *fs, rtems_rfs_ino dir, const char *name,
                            char fill)
{
  rtems_rfs_inode_handle d;
  rtems_rfs_file_handle *fh;
  rtems_rfs_ino ino;
  uint32_t off;
  size_t total = 0;
  if (rtems_rfs_inode_open(fs, dir, &d, true) != 0)
    return 0;
  if (rtems_rfs_dir_lookup_ino(fs, &d, name, strlen(name), &ino, &off) != 0) {
    rtems_rfs_inode_close(fs, &d);
    return 0;
  }
  rtems_rfs_inode_close(fs, &d);
  if (rtems_rfs_file_open(fs, ino, O_RDONLY, &fh) != 0)
    return 0;
  for (;;) {
    size_t avail;
    const char *b;
    if (rtems_rfs_file_io_start(fh, &avail, true) != 0 || avail == 0)
      break;
    b = rtems_rfs_file_data(fh);
    for (size_t i = 0; i < avail; ++i)
      if (b[i] != fill)
        total = (size_t)1 << 30;
    total += avail;
    if (rtems_rfs_file_io_end(fh, avail, true) != 0)
      break;
  }
  rtems_rfs_file_close(fs, fh);
  return total;
}

static void test_rfs_tree(void)
{
  static unsigned char img[128 * 1024];
  rtems_rfs_format_config cfg;
  rtems_rfs_file_system *fs;
  rtems_rfs_ino dir = 0, sub = 0, ino;
  char name[32], link[64];
  size_t len = 0;
  int ok;

  memset(img, 0, sizeof(img));
  rfs_ramdisk_attach(img, sizeof(img), 512);
  memset(&cfg, 0, sizeof(cfg));
  cfg.block_size = 512;
  cfg.max_name_length = 64;
  cfg.group_inodes = 64; /* the default 10% of a 128 KiB image is too few for this tree */
  ok = rtems_rfs_format("/dev/ram", &cfg) == 0;
  ok = ok && rtems_rfs_fs_open("/dev/ram", NULL, 0, RTEMS_RFS_FS_MAX_HELD_BUFFERS, &fs) == 0;
  if (ok) {
    ok = rtems_rfs_inode_create(fs, RTEMS_RFS_ROOT_INO, "dir", 3, S_IFDIR | 0755, 1, 0, 0,
                                &dir) == 0;
    ok = ok && rtems_rfs_inode_create(fs, dir, "sub", 3, S_IFDIR | 0755, 1, 0, 0, &sub) == 0;
    ok = ok && rfs_write_file(fs, sub, "deep.txt", 100, 'd', &ino);
    ok = ok && rfs_write_file(fs, dir, "big.bin", 8 * 512 + 77, 'b', &ino);
    for (int i = 0; ok && i < 24; ++i) {
      snprintf(name, sizeof(name), "file-with-a-long-name-%02d", i);
      ok = rfs_write_file(fs, RTEMS_RFS_ROOT_INO, name, (size_t)i * 13, (char)('A' + i), &ino);
    }
    ok = ok && rtems_rfs_symlink(fs, "link", 4, "dir/sub/deep.txt", 16, 0, 0,
                                 RTEMS_RFS_ROOT_INO) == 0;
    rtems_rfs_fs_close(fs);
  }
  check("rfs_tree_build", ok);
  /* seed: flags byte 0x40 (held buffers 5, no open flags), then the image */
  write_seed("tree.rfs", 0x40, 1, img, sizeof(img));

  rfs_ramdisk_attach(img, sizeof(img), 512);
  ok = ok && rtems_rfs_fs_open("/dev/ram", NULL, 0, RTEMS_RFS_FS_MAX_HELD_BUFFERS, &fs) == 0;
  if (ok) {
    rtems_rfs_inode_handle root;
    uint32_t off;
    rtems_rfs_ino l = 0;
    ok = rfs_read_file(fs, sub, "deep.txt", 'd') == 100 &&
         rfs_read_file(fs, dir, "big.bin", 'b') == 8 * 512 + 77 &&
         rfs_read_file(fs, RTEMS_RFS_ROOT_INO, "file-with-a-long-name-23", 'A' + 23) == 23 * 13;
    if (ok && rtems_rfs_inode_open(fs, RTEMS_RFS_ROOT_INO, &root, true) == 0) {
      ok = rtems_rfs_dir_lookup_ino(fs, &root, "link", 4, &l, &off) == 0;
      rtems_rfs_inode_close(fs, &root);
      ok = ok && rtems_rfs_symlink_read(fs, l, link, sizeof(link), &len) == 0 && len == 16 &&
           memcmp(link, "dir/sub/deep.txt", 16) == 0;
    } else {
      ok = 0;
    }
    rtems_rfs_fs_close(fs);
  }
  check("rfs_tree_read", ok);
  rfs_ramdisk_attach(NULL, 0, 512);
}

int main(int argc, char **argv)
{
  const char *src = getenv("SRC");
  char fixture[512];
  if (argc == 3 && strcmp(argv[1], "--seeds") == 0)
    seed_dir = argv[2];
  snprintf(fixture, sizeof(fixture), "%s/mayhem/untar_txz/testsuite/hello.txz",
           src ? src : "/mayhem");
  test_base64();
  test_untar();
  test_untar_txz(fixture);
  test_record();
  test_record_formats();
  test_fdt();
  test_fatfs();
  test_rfs();
  test_rfs_tree();
  printf("selftest: %d passed, %d failed\n", passed, failed);
  return failed ? 1 : 0;
}
