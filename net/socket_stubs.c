// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

#include <caml/mlvalues.h>
#include <caml/memory.h>
#include <caml/alloc.h>
#include <caml/unixsupport.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <unistd.h>
#include <caml/fail.h>
#include <errno.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>

CAMLprim value octra_suppress_pipe_signal(value fd)
{
#ifdef F_SETNOSIGPIPE
  int rc;
  do {
    rc = fcntl(Int_val(fd), F_SETNOSIGPIPE, 1);
  } while (rc < 0 && errno == EINTR);
  if (rc < 0) uerror("pipe_signal", Nothing);
  return Val_true;
#else
  (void)fd;
  return Val_false;
#endif
}

CAMLprim value octra_opening_descriptor(value number, value write_end)
{
  intnat n = Long_val(number);
  struct stat info;
  if (n < 3 || n > INT_MAX) caml_invalid_argument("invalid opening descriptor");
  int fd = (int)n;
  int flags = fcntl(fd, F_GETFL);
  if (flags < 0 || (flags & O_ACCMODE) != (Bool_val(write_end) ? O_WRONLY : O_RDONLY)
      || fstat(fd, &info) < 0 || !S_ISFIFO(info.st_mode))
    caml_invalid_argument("opening descriptor is not a directed pipe");
  if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) uerror("opening_descriptor", Nothing);
  return Val_int(fd);
}

CAMLprim value octra_opening_owner(value number)
{
  intnat n = Long_val(number);
  struct stat info;
  if (n < 3 || n > INT_MAX) caml_invalid_argument("invalid opening owner");
  int fd = (int)n;
  int flags = fcntl(fd, F_GETFL);
  if (flags < 0 || (flags & O_ACCMODE) != O_RDONLY || fstat(fd, &info) < 0
      || !S_ISREG(info.st_mode) || (info.st_mode & 07777) != 0400
      || info.st_uid != geteuid() || info.st_size != 32 || info.st_nlink != 1)
    caml_invalid_argument("invalid signer owner file");
  if (flock(fd, LOCK_EX | LOCK_NB) < 0) uerror("opening_owner", Nothing);
  if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) uerror("opening_owner", Nothing);
  return Val_unit;
}

CAMLprim value octra_local_ipv4(value host)
{
  struct ifaddrs *interfaces;
  struct in_addr wanted;
  if (inet_pton(AF_INET, String_val(host), &wanted) != 1 || getifaddrs(&interfaces) != 0)
    return Val_false;
  int found = 0;
  for (struct ifaddrs *i = interfaces; i != NULL; i = i->ifa_next) {
    if (!(i->ifa_flags & IFF_UP) || !i->ifa_addr || i->ifa_addr->sa_family != AF_INET)
      continue;
    struct sockaddr_in *addr = (struct sockaddr_in *)i->ifa_addr;
    if (addr->sin_addr.s_addr == wanted.s_addr) {
      found = 1;
      break;
    }
  }
  freeifaddrs(interfaces);
  return Val_bool(found);
}

CAMLprim value octra_accept_codes(value unit)
{
  CAMLparam1(unit);
  CAMLlocal2(result, entry);
  result = Val_emptylist;
#ifdef EPROTO
  entry = caml_alloc_small(2, 0);
  Field(entry, 0) = Val_int(EPROTO);
  Field(entry, 1) = result;
  result = entry;
#endif
#ifdef ENONET
  entry = caml_alloc_small(2, 0);
  Field(entry, 0) = Val_int(ENONET);
  Field(entry, 1) = result;
  result = entry;
#endif
  CAMLreturn(result);
}