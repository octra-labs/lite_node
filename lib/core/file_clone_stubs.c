// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <caml/memory.h>
#include <caml/mlvalues.h>
#include <caml/signals.h>

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/fs.h>
#include <sys/ioctl.h>
#endif

#ifdef __APPLE__
#include <sys/attr.h>
#include <sys/clonefile.h>
#endif

#if (defined(__linux__) && defined(FICLONE)) || defined(__APPLE__)
static int octra_clone_open_regular(const char *path)
{
  struct stat info;
  int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return -1;
  if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode)) return fd;
  close(fd);
  return -1;
}

static int octra_clone_closed(int fd)
{
  return close(fd) == 0 || errno == EINTR;
}
#endif

#if defined(__linux__) && defined(FICLONE)
static int octra_clone_run(const char *source, const char *target)
{
  int input = octra_clone_open_regular(source);
  if (input < 0) return 0;
  int output = open(target, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
  if (output < 0) {
    close(input);
    return 0;
  }
  int cloned = ioctl(output, FICLONE, input) == 0 && fsync(output) == 0;
  int closed = octra_clone_closed(output);
  close(input);
  if (cloned && closed) return 1;
  unlink(target);
  return 0;
}
#elif defined(__APPLE__)
static int octra_clone_run(const char *source, const char *target)
{
  int input = octra_clone_open_regular(source);
  if (input < 0) return 0;
  int cloned = fclonefileat(input, AT_FDCWD, target,
    CLONE_NOFOLLOW | CLONE_NOOWNERCOPY) == 0;
  close(input);
  if (!cloned) return 0;
  int output = open(target, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  int ready = output >= 0 && fchmod(output, 0640) == 0 && fsync(output) == 0;
  if (output >= 0 && !octra_clone_closed(output)) ready = 0;
  if (ready) return 1;
  unlink(target);
  return 0;
}
#else
static int octra_clone_run(const char *source, const char *target)
{
  (void)source;
  (void)target;
  return 0;
}
#endif

CAMLprim value octra_file_clone(value source, value target)
{
  CAMLparam2(source, target);
  if (!caml_string_is_c_safe(source) || !caml_string_is_c_safe(target)) {
    CAMLreturn(Val_false);
  }
  char *input = caml_stat_strdup_noexc(String_val(source));
  char *output = caml_stat_strdup_noexc(String_val(target));
  int cloned = 0;
  if (input != NULL && output != NULL) {
    caml_enter_blocking_section();
    cloned = octra_clone_run(input, output);
    caml_leave_blocking_section();
  }
  if (input != NULL) caml_stat_free(input);
  if (output != NULL) caml_stat_free(output);
  CAMLreturn(Val_bool(cloned));
}