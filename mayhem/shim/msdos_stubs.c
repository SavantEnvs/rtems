#include "fat.h"
#include "fat_file.h"

/* fat_file_update() calls back into the msdos layer (msdos_misc.c, libio-bound, not built) to
 * rewrite a changed directory entry. The dosfs harness and selftest never modify a file, so these are only
 * reached for metadata changes it does not make; they succeed without writing. */
int fat_file_write_first_cluster_num(fat_fs_info_t *fs_info, fat_file_fd_t *fat_fd)
{
  (void)fs_info; (void)fat_fd;
  return RC_OK;
}
int fat_file_write_file_size(fat_fs_info_t *fs_info, fat_file_fd_t *fat_fd)
{
  (void)fs_info; (void)fat_fd;
  return RC_OK;
}
int fat_file_write_time_and_date(fat_fs_info_t *fs_info, fat_file_fd_t *fat_fd)
{
  (void)fs_info; (void)fat_fd;
  return RC_OK;
}
