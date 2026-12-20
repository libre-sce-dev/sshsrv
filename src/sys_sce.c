/* Copyright (C) 2025 John Törnblom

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

#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libutil.h>

#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>

#include "log.h"
#include "shell.h"
#include "sys.h"


/* Fields of Sony's struct kinfo_proc, which differs from that of FreeBSD */
#define KI_STRUCTSIZE(p) (*(int*)(p))
#define KI_PID(p)        (*(pid_t*)((p) + 72))
#define KI_TDNAME(p)     ((char*)(p) + 447)

#define THREAD_NAME "sshsrv.elf"

#define SOCKBUF_SIZE 0x100000


typedef struct notify_request {
  char useless1[45];
  char message[3075];
} notify_request_t;


int sceKernelSendNotificationRequest(int, notify_request_t*, size_t, int);


/**
 * The kernel grows socket buffers to 128 KiB at most, which limits the speed of
 * a connection. Larger ones are inherited by the sockets that get accepted.
 **/
void
sys_tune_listener(int fd) {
  int size = SOCKBUF_SIZE;

  if(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) ||
     setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size))) {
    LOG_PERROR("setsockopt");
  }
}


int
sys_login_tty(int fd) {
  return login_tty(fd);
}


int
sys_openpty(int *master, int *slave, char *name,
	    const struct termios *term, const struct winsize *win) {
  return openpty(master, slave, name, (struct termios*)term,
		 (struct winsize*)win);
}


/**
 * Show a message on the screen.
 **/
static void
notify(const char *fmt, ...) {
  notify_request_t req;
  va_list args;

  bzero(&req, sizeof req);
  va_start(args, fmt);
  vsnprintf(req.message, sizeof req.message, fmt, args);
  va_end(args);

  sceKernelSendNotificationRequest(0, &req, sizeof req, 0);
  LOG_PUTS(req.message);
}


/**
 * Get the pid of another process with the given thread name, or -1.
 **/
static pid_t
find_pid(const char* name) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  pid_t mypid = getpid();
  pid_t pid = -1;
  size_t buf_size;
  uint8_t *buf;

  if(sysctl(mib, 4, 0, &buf_size, 0, 0)) {
    LOG_PERROR("sysctl");
    return -1;
  }

  if(!(buf=malloc(buf_size))) {
    LOG_PERROR("malloc");
    return -1;
  }

  if(sysctl(mib, 4, buf, &buf_size, 0, 0)) {
    LOG_PERROR("sysctl");
    free(buf);
    return -1;
  }

  for(uint8_t *p=buf; p<buf+buf_size; p+=KI_STRUCTSIZE(p)) {
    if(!strcmp(name, KI_TDNAME(p)) && mypid != KI_PID(p)) {
      pid = KI_PID(p);
    }
  }

  free(buf);

  return pid;
}


int
sys_init(void) {
  pid_t pid;

  syscall(SYS_thr_set_name, -1, THREAD_NAME);

  for(int i=0; (pid=find_pid(THREAD_NAME)) > 0; i++) {
    if(i >= 10) {
      notify("Unable to kill the running sshsrv (pid %d)", pid);
      return -1;
    }
    if(kill(pid, SIGKILL)) {
      LOG_PERROR("kill");
    }
    sleep(1);
  }

  if(shell_init(BUSYBOX_PATH)) {
    notify("Unable to install %s", BUSYBOX_PATH);
  }

  notify("Serving SSH on port 22");

  return 0;
}
