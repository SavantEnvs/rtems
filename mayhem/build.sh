#!/usr/bin/env bash
#
# mayhem/build.sh — build the RTEMS fuzz harnesses.
#
# RTEMS only builds (waf) for bare-metal BSPs with an <arch>-rtems cross toolchain; there is no
# Linux/POSIX BSP. The untrusted-input parsers in cpukit are plain C, so this compiles those
# cpukit/contrib sources natively for the host with the base image's clang + sanitizers and
# links them into libFuzzer harnesses (mayhem/harnesses/). mayhem/shim/ supplies the two headers
# the RTEMS build would generate (config.h, rtems/score/cpuopts.h) and, for RFS, a RAM block
# device behind the rtems/bdbuf.h API. cpukit/include is searched with -idirafter so its own
# newlib-flavoured libc headers never shadow glibc's.
#
# Outputs (all under the gitignored mayhem/build/):
#   mayhem/build/fuzz_<t>             libFuzzer target (Mayhemfile_<t>)
#   mayhem/build/fuzz_<t>-standalone  run-once reproducer
#   mayhem/build/selftest             known-answer suite run by mayhem/test.sh (normal flags)
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
M=mayhem
H=$M/harnesses
OUT=$M/build

INC=(-DHAVE_CONFIG_H -DRTEMS_RFS_USE_LIBBLOCK=1 -I"$M/shim"
     -idirafter cpukit/include -idirafter cpukit/contrib/include
     -idirafter contrib/cpukit/zlib -idirafter contrib/cpukit/xz-embedded/userspace
     -idirafter contrib/cpukit/fatfs -idirafter cpukit/libfs/src/rfs -idirafter cpukit/libfs/src/dosfs)

# untar.c's file-system calls go to the in-memory table in harnesses/untar_env.c.
UNTAR_ENV=(-Dmkdir=fz_mkdir -Dlstat=fz_lstat -Dunlink=fz_unlink -Dsymlink=fz_symlink
           -Dopen=fz_open -Dcreat=fz_creat -Dwrite=fz_write -Dclose=fz_close)

ZLIB_SRCS=(contrib/cpukit/zlib/{adler32,crc32,inflate,inffast,inftrees,zutil}.c)
XZ_SRCS=(contrib/cpukit/xz-embedded/linux/lib/xz/{xz_crc32,xz_dec_lzma2,xz_dec_stream}.c)
UNTAR_SRCS=(cpukit/libmisc/untar/untar_tgz.c cpukit/libmisc/untar/untar_txz.c
            "${ZLIB_SRCS[@]}" "${XZ_SRCS[@]}" "$H/untar_env.c")
FDT_SRCS=(cpukit/dtc/libfdt/{fdt,fdt_ro,fdt_wip,fdt_sw,fdt_rw,fdt_strerror,fdt_empty_tree,fdt_addresses}.c)
FATFS_SRCS=(contrib/cpukit/fatfs/{ff,ffunicode}.c)
DOSFS_CORE=(cpukit/libfs/src/dosfs/{fat,fat_file,fat_fat_operations}.c "$M/shim/msdos_stubs.c")
DOSFS_SRCS=("${DOSFS_CORE[@]}" "$M/shim/rfs_ramdisk.c")
RFS_SRCS=(cpukit/libfs/src/rfs/rtems-rfs-{bitmaps,block,buffer,buffer-bdbuf,dir,dir-hash,file,file-system,format,group,inode,link,trace}.c
          "$M/shim/rfs_ramdisk.c")

# compile <objdir> <extra cflags (one string)> <src>... ; object paths -> $OBJS
compile() {
  local dir="$1" flags="$2"; shift 2
  local s o
  OBJS=()
  mkdir -p "$dir"
  for s in "$@"; do
    o="$dir/$(echo "$s" | tr '/' '_' | sed 's/\.c$/.o/')"
    local extra=()
    case "$s" in
      cpukit/libmisc/untar/untar.c) extra=("${UNTAR_ENV[@]}");;
      # the device node RFS / dosfs open is the RAM disk in shim/rfs_ramdisk.c
      cpukit/libfs/src/rfs/rtems-rfs-buffer.c|cpukit/libfs/src/dosfs/fat.c) extra=(-Dopen=rfs_dev_open -Dfstat=rfs_dev_fstat -Dclose=rfs_dev_close);;
    esac
    # RFS bitmaps use 32-bit elements and RTEMS_RFS_BITMAP_TEST_BIT shifts an int 1 into bit 31
    # on every valid image (implementation-defined, benign); relax only UBSan's shift-base check
    # for RFS. ASan and every other UBSan check stay on and halting.
    case "$s" in cpukit/libfs/src/rfs/*) extra+=(-fno-sanitize=shift-base);; esac
    # shellcheck disable=SC2086
    "$CC" -c $flags "${INC[@]}" "${extra[@]}" "$s" -o "$o"
    OBJS+=("$o")
  done
}

target_srcs() {
  case "$1" in
    untar)         echo "$H/fuzz_untar.c cpukit/libmisc/untar/untar.c ${UNTAR_SRCS[*]}";;
    untar_tgz)     echo "$H/fuzz_untar_tgz.c cpukit/libmisc/untar/untar.c ${UNTAR_SRCS[*]}";;
    untar_txz)     echo "$H/fuzz_untar_txz.c cpukit/libmisc/untar/untar.c ${UNTAR_SRCS[*]}";;
    record_client) echo "$H/fuzz_record_client.c cpukit/libtrace/record/record-client.c";;
    base64)        echo "$H/fuzz_base64.c cpukit/base64/base64-decode.c";;
    libfdt)        echo "$H/fuzz_libfdt.c ${FDT_SRCS[*]}";;
    fatfs)         echo "$H/fuzz_fatfs.c ${FATFS_SRCS[*]}";;
    rfs)           echo "$H/fuzz_rfs.c ${RFS_SRCS[*]}";;
    dosfs)         echo "$H/fuzz_dosfs.c ${DOSFS_SRCS[*]}";;
  esac
}
TARGETS=(untar untar_tgz untar_txz record_client base64 libfdt fatfs rfs dosfs)

FUZZ_CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link"
mkdir -p "$OUT"

# lsan_off: leaks are not the bug class fuzzed here (SPEC §6.2 item 15).
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$M/lsan_off.c" -o "$OUT/lsan_off.o"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

for t in "${TARGETS[@]}"; do
  # shellcheck disable=SC2046
  compile "$OUT/obj-$t" "$FUZZ_CFLAGS" $(target_srcs "$t")
  "$CC" $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${OBJS[@]}" "$OUT/lsan_off.o" -o "$OUT/fuzz_$t"
  "$CC" $SANITIZER_FLAGS $DEBUG_FLAGS "${OBJS[@]}" "$OUT/lsan_off.o" "$OUT/standalone_main.o" -o "$OUT/fuzz_$t-standalone"
done

# Known-answer suite, normal flags (no sanitizers): exercises the same cpukit sources.
TEST_FLAGS="-O1 -g $COVERAGE_FLAGS"
compile "$OUT/obj-test" "$TEST_FLAGS" "$M/selftest/selftest.c" \
  cpukit/libmisc/untar/untar.c "${UNTAR_SRCS[@]}" contrib/cpukit/zlib/{deflate,trees}.c \
  cpukit/libtrace/record/record-client.c cpukit/base64/base64-{decode,encode}.c \
  "${FDT_SRCS[@]}" "${FATFS_SRCS[@]}" "${RFS_SRCS[@]}" "${DOSFS_CORE[@]}"
"$CC" $TEST_FLAGS "${OBJS[@]}" -o "$OUT/selftest"
echo "build.sh: built ${#TARGETS[@]} targets + selftest in $OUT"
