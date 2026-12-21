/* Copyright (C) 2026 John Törnblom

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/stat.h>
#include <sys/time.h>

#include <libssh/sftpserver.h>

#include "log.h"
#include "sftp_wfile.h"


/**
 * Merging writes makes uploads much faster.
 **/
#define WBUF_SIZE 0x100000


/**
 * Seconds without new writes, after which held data is written out
 **/
#define IDLE_MAX 1


/**
 * Room that a reply needs in the channel window, so that sending it can't block
 **/
#define REPLY_MAX 8192


/**
 * Same limit as in libssh
 **/
#define PACKET_MAX 0x10000000


/**
 *
 **/
struct sftp_wfile {
  struct sftp_wfile *next;
  uint32_t handle; // as sent to the client
  int fd;
  int err;         // errno of a failed write, reported to the client from then on
  char *buf;
  uint64_t off;    // where in the file buf belongs
  size_t len;
  time_t last;     // time of the latest write
};


/**
 * Unread part of a packet.
 **/
typedef struct reader {
  const uint8_t *p;
  size_t len;
  int err;         // tried to read past the end
} reader_t;


/**
 *
 **/
static const uint8_t*
read_bytes(reader_t *r, size_t n) {
  const uint8_t *p = r->p;

  if(r->err || n > r->len) {
    r->err = 1;
    return 0;
  }
  r->p += n;
  r->len -= n;

  return p;
}


/**
 *
 **/
static uint32_t
read_u32(reader_t *r) {
  const uint8_t *p = read_bytes(r, 4);

  return p ? (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3] : 0;
}


/**
 *
 **/
static uint64_t
read_u64(reader_t *r) {
  uint64_t hi = read_u32(r);

  return hi << 32 | read_u32(r);
}


/**
 *
 **/
static const uint8_t*
read_string(reader_t *r, uint32_t *len) {
  *len = read_u32(r);

  return read_bytes(r, *len);
}


/**
 *
 **/
static void
read_attr(reader_t *r, struct sftp_attributes_struct *attr) {
  memset(attr, 0, sizeof(*attr));

  attr->flags = read_u32(r);
  if(attr->flags & SSH_FILEXFER_ATTR_SIZE) {
    attr->size = read_u64(r);
  }
  if(attr->flags & SSH_FILEXFER_ATTR_UIDGID) {
    attr->uid = read_u32(r);
    attr->gid = read_u32(r);
  }
  if(attr->flags & SSH_FILEXFER_ATTR_PERMISSIONS) {
    attr->permissions = read_u32(r);
  }
  if(attr->flags & SSH_FILEXFER_ATTR_ACMODTIME) {
    attr->atime = read_u32(r);
    attr->mtime = read_u32(r);
  }
}


/**
 *
 **/
static time_t
now(void) {
  struct timespec ts = {0};

  clock_gettime(CLOCK_MONOTONIC, &ts);

  return ts.tv_sec;
}


/**
 * Reply with the status for an errno, mapped as libssh does. Zero is success.
 **/
static int
reply_errno(sftp_client_message msg, int err) {
  uint32_t status;

  switch(err) {
  case 0:
    status = SSH_FX_OK;
    break;
  case ENOENT:
  case ENOTDIR:
  case EBADF:
  case ELOOP:
    status = SSH_FX_NO_SUCH_FILE;
    break;
  case EPERM:
  case EACCES:
  case EFAULT:
    status = SSH_FX_PERMISSION_DENIED;
    break;
  case ENAMETOOLONG:
  case EINVAL:
    status = SSH_FX_BAD_MESSAGE;
    break;
  case ENOSYS:
    status = SSH_FX_OP_UNSUPPORTED;
    break;
  default:
    status = SSH_FX_FAILURE;
    break;
  }

  return sftp_reply_status(msg, status, err ? strerror(err) : 0);
}


/**
 * Write all data at the given offset. Failures are kept in f->err.
 **/
static void
wfile_pwrite(sftp_wfile_t *f, const char *data, size_t len, uint64_t off) {
  ssize_t n;

  while(len && !f->err) {
    if((n=pwrite(f->fd, data, len, off)) > 0) {
      data += n;
      len -= n;
      off += n;
    } else if(!n) {
      f->err = EIO;
    } else if(errno != EINTR) {
      f->err = errno;
    }
  }
}


/**
 * Write out the data held for a file.
 **/
static void
wfile_flush(sftp_wfile_t *f) {
  if(f->len) {
    wfile_pwrite(f, f->buf, f->len, f->off);
    f->len = 0;
  }
}


/**
 * Hold data for a file, writing it out in chunks that are aligned in the file.
 **/
static void
wfile_write(sftp_wfile_t *f, const char *data, size_t len, uint64_t off) {
  size_t room;

  if(f->len && off != f->off + f->len) {
    wfile_flush(f);
  }

  // without memory to spare, write directly
  if(!f->buf && !(f->buf=malloc(WBUF_SIZE))) {
    wfile_pwrite(f, data, len, off);
    return;
  }

  while(len && !f->err) {
    if(!f->len) {
      f->off = off;
    }

    room = WBUF_SIZE - f->off % WBUF_SIZE - f->len;
    if(room > len) {
      room = len;
    }
    memcpy(f->buf + f->len, data, room);
    f->len += room;
    data += room;
    off += room;
    len -= room;

    if(!((f->off + f->len) % WBUF_SIZE)) {
      wfile_flush(f);
    }
  }

  f->last = now();
}


/**
 * Write out and close a file, and free it. Returns zero, or an errno.
 **/
static int
wfile_close(sftp_wfile_t *f) {
  int err;

  wfile_flush(f);
  if(close(f->fd) && !f->err) {
    f->err = errno;
  }
  err = f->err;
  free(f->buf);
  free(f);

  return err;
}


/**
 * Open a file for writing only, with the same flags and mode as libssh does.
 **/
static int
on_open(sftp_client_message msg, sftp_wfile_t **files, reader_t r) {
  struct sftp_attributes_struct attr;
  const uint8_t *name;
  uint32_t name_len;
  uint32_t pflags;
  int flags = O_WRONLY;
  ssh_string handle;
  sftp_wfile_t *f;
  char *path;
  int err;

  name = read_string(&r, &name_len);
  pflags = read_u32(&r);
  read_attr(&r, &attr);
  if(r.err) {
    return SSH_ERROR;
  }

  if(pflags & SSH_FXF_APPEND) {
    flags |= O_APPEND;
  }
  if(pflags & SSH_FXF_CREAT) {
    flags |= O_CREAT;
  }
  if(pflags & SSH_FXF_TRUNC) {
    flags |= O_TRUNC;
  }
  if(!(attr.flags & SSH_FILEXFER_ATTR_PERMISSIONS)) {
    attr.permissions = 0666;
  }

  path = strndup((const char*)name, name_len);
  f = calloc(1, sizeof(sftp_wfile_t));
  if(!path || !f) {
    free(path);
    free(f);
    return reply_errno(msg, ENOMEM);
  }

  f->fd = open(path, flags, attr.permissions & 07777);
  err = errno;
  free(path);
  if(f->fd < 0) {
    free(f);
    return reply_errno(msg, err);
  }

  if(!(handle=sftp_handle_alloc(msg->sftp, f))) {
    wfile_close(f);
    return reply_errno(msg, EMFILE);
  }
  memcpy(&f->handle, ssh_string_data(handle), sizeof(f->handle));
  f->next = *files;
  *files = f;

  err = sftp_reply_handle(msg, handle);
  ssh_string_free(handle);

  return err;
}


/**
 *
 **/
static int
on_write(sftp_client_message msg, sftp_wfile_t *f, reader_t r) {
  const uint8_t *data;
  uint64_t off;
  uint32_t len;

  off = read_u64(&r);
  data = read_string(&r, &len);
  if(r.err) {
    return SSH_ERROR;
  }

  if(!f->err) {
    wfile_write(f, (const char*)data, len, off);
  }

  return reply_errno(msg, f->err);
}


/**
 *
 **/
static int
on_fstat(sftp_client_message msg, sftp_wfile_t *f) {
  struct sftp_attributes_struct attr = {0};
  struct stat st;

  if(fstat(f->fd, &st)) {
    return reply_errno(msg, errno);
  }

  attr.flags = SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_UIDGID |
    SSH_FILEXFER_ATTR_PERMISSIONS | SSH_FILEXFER_ATTR_ACMODTIME;
  attr.size = st.st_size;
  attr.uid = st.st_uid;
  attr.gid = st.st_gid;
  attr.permissions = st.st_mode;
  attr.atime = st.st_atime;
  attr.mtime = st.st_mtime;

  return sftp_reply_attr(msg, &attr);
}


/**
 *
 **/
static int
on_fsetstat(sftp_client_message msg, sftp_wfile_t *f, reader_t r) {
  struct sftp_attributes_struct attr;
  struct timeval tv[2] = {{0}};

  read_attr(&r, &attr);
  if(r.err) {
    return SSH_ERROR;
  }

  tv[0].tv_sec = attr.atime;
  tv[1].tv_sec = attr.mtime;

  // the mode after the owner, as a new owner may clear the setuid and setgid bits
  if(((attr.flags & SSH_FILEXFER_ATTR_SIZE) &&
      ftruncate(f->fd, attr.size)) ||
     ((attr.flags & SSH_FILEXFER_ATTR_UIDGID) &&
      fchown(f->fd, attr.uid, attr.gid)) ||
     ((attr.flags & SSH_FILEXFER_ATTR_PERMISSIONS) &&
      fchmod(f->fd, attr.permissions & 07777)) ||
     ((attr.flags & SSH_FILEXFER_ATTR_ACMODTIME) &&
      futimes(f->fd, tv))) {
    return reply_errno(msg, errno);
  }

  return reply_errno(msg, 0);
}


/**
 *
 **/
static int
on_close(sftp_client_message msg, sftp_wfile_t **files, sftp_wfile_t *f) {
  while(*files != f) {
    files = &(*files)->next;
  }
  *files = f->next;
  sftp_handle_remove(msg->sftp, f);

  return reply_errno(msg, wfile_close(f));
}


/**
 * Find the file that a packet refers to with a handle, if it is one of ours.
 **/
static sftp_wfile_t*
find_file(sftp_wfile_t *f, uint8_t type, reader_t *r) {
  const uint8_t *handle;
  uint32_t len;

  switch(type) {
  case SSH_FXP_CLOSE:
  case SSH_FXP_READ:
  case SSH_FXP_WRITE:
  case SSH_FXP_FSTAT:
  case SSH_FXP_FSETSTAT:
  case SSH_FXP_READDIR:
    break;
  default:
    return 0;
  }

  handle = read_string(r, &len);
  if(!handle || len != sizeof(f->handle)) {
    return 0;
  }
  while(f && memcmp(&f->handle, handle, len)) {
    f = f->next;
  }

  return f;
}


/**
 * Check if a packet opens a file for writing only.
 **/
static int
is_write_open(uint8_t type, reader_t r) {
  uint32_t flags;
  uint32_t len;

  if(type != SSH_FXP_OPEN) {
    return 0;
  }

  read_string(&r, &len);
  flags = read_u32(&r);

  return !r.err && (flags & (SSH_FXF_READ | SSH_FXF_WRITE)) == SSH_FXF_WRITE;
}


/**
 * Handle a complete packet. Returns zero if it has to wait for the channel
 * window to grow, SSH_ERROR on errors, or else a positive number.
 **/
static int
on_packet(sftp_session *sftp, sftp_wfile_t **files, ssh_channel ch,
	  uint8_t *data, uint32_t len, int is_stderr) {
  struct sftp_client_message_struct msg = {0};
  reader_t r = {data + 5, len - 5, 0};
  uint8_t type = data[4];
  const uint8_t *id;
  sftp_wfile_t *f;
  int err;

  // a request may depend on what was written, e.g. ask for the file size
  if(type != SSH_FXP_WRITE) {
    for(f=*files; f; f=f->next) {
      wfile_flush(f);
    }
  }

  id = read_bytes(&r, sizeof(msg.id));
  f = find_file(*files, type, &r);
  if(!id || (!f && !is_write_open(type, r))) {
    return sftp_channel_default_data_callback((*sftp)->session, ch, data, len,
					      is_stderr, sftp);
  }

  if(ssh_channel_window_size(ch) < REPLY_MAX) {
    return 0;
  }

  msg.sftp = *sftp;
  msg.type = type;
  memcpy(&msg.id, id, sizeof(msg.id)); // replies send it back as is

  switch(type) {
  case SSH_FXP_OPEN:
    err = on_open(&msg, files, r);
    break;
  case SSH_FXP_WRITE:
    err = on_write(&msg, f, r);
    break;
  case SSH_FXP_FSTAT:
    err = on_fstat(&msg, f);
    break;
  case SSH_FXP_FSETSTAT:
    err = on_fsetstat(&msg, f, r);
    break;
  case SSH_FXP_CLOSE:
    err = on_close(&msg, files, f);
    break;
  default: // can't read from a file opened for writing only
    err = reply_errno(&msg, EACCES);
    break;
  }

  if(err) {
    LOG_STDERR("%s\n", "bad SFTP packet, or unable to reply");
    ssh_channel_send_eof(ch);
    ssh_channel_close(ch);
    return SSH_ERROR;
  }

  return len;
}


int
sftp_wfile_on_data(sftp_session *sftp, sftp_wfile_t **files, ssh_channel ch,
		   void *data, uint32_t len, int is_stderr) {
  uint8_t *p = data;
  uint32_t taken = 0;
  uint32_t size;
  reader_t r;
  int n;

  // the length of a packet excludes the length field itself
  while(len - taken >= 5) {
    r = (reader_t){p + taken, 4, 0};
    size = read_u32(&r);
    if(size < 1 || size > PACKET_MAX) {
      return SSH_ERROR;
    }
    if(size > len - taken - 4) {
      break; // libssh keeps it until the rest has arrived
    }

    if((n=on_packet(sftp, files, ch, p + taken, size + 4, is_stderr)) < 0) {
      return n;
    }
    if(!n) {
      break;
    }
    taken += size + 4;
  }

  return taken;
}


void
sftp_wfile_flush_idle(sftp_wfile_t *f) {
  time_t t = f ? now() : 0;

  for(; f; f=f->next) {
    if(f->len && t - f->last > IDLE_MAX) {
      wfile_flush(f);
    }
  }
}


void
sftp_wfile_close_all(sftp_wfile_t **files) {
  sftp_wfile_t *f;
  int err;

  while((f=*files)) {
    *files = f->next;
    if((err=wfile_close(f))) {
      LOG_STDERR("unable to write an uploaded file: %s\n", strerror(err));
    }
  }
}
