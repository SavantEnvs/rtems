/*
 * Environment for the untar harnesses: cpukit/libmisc/untar/untar.c is compiled with
 * -Dmkdir=fz_mkdir -Dopen=fz_open ... so the paths it takes from an archive go to this
 * in-memory file table instead of the real filesystem (an archive may name absolute or
 * "../" paths). Only libc file-system calls are mocked; all untar code runs unmodified.
 * The table is reset before every input (untar_env_reset), so each input starts from an
 * empty tree.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <rtems/print.h>

#define ENV_MAX 64
#define ENV_PATH 256

struct env_node {
  char path[ENV_PATH];
  mode_t type;
};

static struct env_node env_nodes[ENV_MAX];
static int env_count;
static int env_fds;
unsigned long untar_env_bytes;

void untar_env_reset(void)
{
  env_count = 0;
  env_fds = 0;
  untar_env_bytes = 0;
}

int untar_env_count(void) { return env_count; }

static struct env_node *env_find(const char *p)
{
  for (int i = 0; i < env_count; ++i)
    if (strcmp(env_nodes[i].path, p) == 0)
      return &env_nodes[i];
  return NULL;
}

static int env_add(const char *p, mode_t type)
{
  if (strlen(p) >= ENV_PATH || env_count >= ENV_MAX) {
    errno = ENOSPC;
    return -1;
  }
  strcpy(env_nodes[env_count].path, p);
  env_nodes[env_count].type = type;
  ++env_count;
  return 0;
}

int fz_mkdir(const char *p, mode_t m)
{
  (void)m;
  if (env_find(p) != NULL) {
    errno = EEXIST;
    return -1;
  }
  return env_add(p, S_IFDIR);
}

int fz_lstat(const char *p, struct stat *st)
{
  struct env_node *n = env_find(p);
  if (n == NULL) {
    errno = ENOENT;
    return -1;
  }
  memset(st, 0, sizeof(*st));
  st->st_mode = n->type | 0755;
  return 0;
}

int fz_unlink(const char *p)
{
  struct env_node *n = env_find(p);
  if (n == NULL || n->type == S_IFDIR) {
    errno = n == NULL ? ENOENT : EISDIR;
    return -1;
  }
  *n = env_nodes[--env_count];
  return 0;
}

int fz_symlink(const char *target, const char *p)
{
  (void)target;
  if (env_find(p) != NULL) {
    errno = EEXIST;
    return -1;
  }
  return env_add(p, S_IFLNK);
}

static int env_create(const char *p)
{
  struct env_node *n = env_find(p);
  if (n != NULL) {
    if (n->type == S_IFDIR) {
      errno = EISDIR;
      return -1;
    }
  } else if (env_add(p, S_IFREG) != 0) {
    return -1;
  }
  return 1000 + env_fds++;
}

int fz_open(const char *p, int flags, ...)
{
  (void)flags;
  return env_create(p);
}

int fz_creat(const char *p, mode_t m)
{
  (void)m;
  return env_create(p);
}

ssize_t fz_write(int fd, const void *buf, size_t n)
{
  (void)fd;
  /* Touch every byte so ASan sees out-of-bounds source ranges. */
  const volatile unsigned char *b = buf;
  for (size_t i = 0; i < n; ++i)
    untar_env_bytes += b[i];
  return (ssize_t)n;
}

int fz_close(int fd)
{
  (void)fd;
  return 0;
}

/* rtems_printf() lives in RTEMS' libcsupport; format into a scratch buffer and drop it. */
int rtems_printf(const rtems_printer *printer, const char *format, ...)
{
  char buf[512];
  va_list ap;
  int n;
  (void)printer;
  va_start(ap, format);
  n = vsnprintf(buf, sizeof(buf), format, ap);
  va_end(ap);
  return n;
}
