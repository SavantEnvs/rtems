/* Fuzz FatFs (contrib/cpukit/fatfs/ff.c) on a FAT volume image: f_mount() BPB/boot-sector and
 * partition parsing, FSInfo, directory walking and cluster-chain reads. The input is the
 * disk image, served by the RAM-disk diskio below (disk_read/ioctl over the fuzz bytes;
 * writes go to a private copy). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "ff.h"
#include "diskio.h"

static uint8_t *disk;
static size_t disk_sectors;
static volatile uint32_t sink;

DSTATUS disk_initialize(BYTE pdrv) { return pdrv == 0 ? 0 : STA_NOINIT; }
DSTATUS disk_status(BYTE pdrv) { return pdrv == 0 ? 0 : STA_NOINIT; }

DRESULT disk_read(BYTE pdrv, BYTE *buff, LBA_t sector, UINT count)
{
  if (pdrv != 0 || sector >= disk_sectors || count > disk_sectors - sector)
    return RES_PARERR;
  memcpy(buff, disk + (size_t)sector * 512, (size_t)count * 512);
  return RES_OK;
}

DRESULT disk_write(BYTE pdrv, const BYTE *buff, LBA_t sector, UINT count)
{
  if (pdrv != 0 || sector >= disk_sectors || count > disk_sectors - sector)
    return RES_PARERR;
  memcpy(disk + (size_t)sector * 512, buff, (size_t)count * 512);
  return RES_OK;
}

DRESULT disk_ioctl(BYTE pdrv, BYTE cmd, void *buff)
{
  if (pdrv != 0)
    return RES_PARERR;
  switch (cmd) {
  case CTRL_SYNC: return RES_OK;
  case GET_SECTOR_COUNT: *(LBA_t *)buff = (LBA_t)disk_sectors; return RES_OK;
  case GET_SECTOR_SIZE: *(WORD *)buff = 512; return RES_OK;
  case GET_BLOCK_SIZE: *(DWORD *)buff = 1; return RES_OK;
  default: return RES_PARERR;
  }
}

DWORD get_fattime(void) { return ((DWORD)(2025 - 1980) << 25) | (1u << 21) | (1u << 16); }

static void walk(char *path, size_t plen, int depth)
{
  DIR dir;
  FILINFO fi;
  if (depth > 4 || f_opendir(&dir, path) != FR_OK)
    return;
  for (int n = 0; n < 64; ++n) {
    if (f_readdir(&dir, &fi) != FR_OK || fi.fname[0] == 0)
      break;
    size_t nl = strlen(fi.fname);
    if (plen + 1 + nl + 1 > 256)
      continue;
    path[plen] = '/';
    memcpy(path + plen + 1, fi.fname, nl + 1);
    if (fi.fattrib & AM_DIR) {
      walk(path, plen + 1 + nl, depth + 1);
    } else {
      FIL f;
      if (f_open(&f, path, FA_READ) == FR_OK) {
        BYTE buf[512];
        UINT br;
        for (int k = 0; k < 16; ++k) {
          if (f_read(&f, buf, sizeof(buf), &br) != FR_OK || br == 0)
            break;
          sink += buf[br - 1];
        }
        f_lseek(&f, f_size(&f) / 2);
        f_close(&f);
      }
      FILINFO st;
      if (f_stat(path, &st) == FR_OK)
        sink += (uint32_t)st.fsize;
    }
    path[plen] = 0;
  }
  f_closedir(&dir);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  /* FatFs keeps the work area registered (FatFs[0]) even when mounting fails, so it is static
   * and always unregistered with f_mount(NULL) before returning. */
  static FATFS fs;
  char path[257] = "";
  DWORD nclst;
  FATFS *pfs;

  if (size < 512 || size > (8u << 20))
    return -1;
  disk_sectors = size / 512;
  disk = malloc(disk_sectors * 512);
  memcpy(disk, data, disk_sectors * 512);
  memset(&fs, 0, sizeof(fs));
  if (f_mount(&fs, "", 1) == FR_OK) {
    if (f_getfree("", &nclst, &pfs) == FR_OK)
      sink += nclst;
    walk(path, 0, 0);
    /* Write path: create a file, extend it, then remove it (FAT allocation code). */
    {
      FIL f;
      UINT bw;
      if (f_open(&f, "/FUZZ.TXT", FA_WRITE | FA_CREATE_ALWAYS) == FR_OK) {
        f_write(&f, data, size < 2048 ? (UINT)size : 2048, &bw);
        f_close(&f);
        f_unlink("/FUZZ.TXT");
      }
    }
  }
  f_mount(NULL, "", 0);
  free(disk);
  disk = NULL;
  return 0;
}
