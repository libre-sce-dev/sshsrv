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

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/stat.h>

#include "asset.h"
#include "log.h"
#include "shell.h"


#define LOCAL_SHELL "/user/local/bin/sh"


INCASSET(busybox, BUSYBOX_BIN);


static char shell_path[PATH_MAX];
static char shell_envstr[PATH_MAX + 6];
static int shell_fd = -1;
static int shell_maxfd = 1024;
static char shell_banner[1024];
static int shell_banner_len;


/**
 * The greeting of interactive shells.
 **/
static void
shell_banner_init(void) {
  shell_banner_len = snprintf(shell_banner, sizeof shell_banner,
    ".-------------------------------------------------------------.\n"
    "|             _                                       _    __ |\n"
    "| ___   ___  | |__    ___   _ __  __   __       ___  | |  / _||\n"
    "|/ __| / __| | '_ \\  / __| | '__| \\ \\ / /      / _ \\ | | | |_ |\n"
    "|\\__ \\ \\__ \\ | | | | \\__ \\ | |     \\ V /   _  |  __/ | | |  _||\n"
    "||___/ |___/ |_| |_| |___/ |_|      \\_/   (_)  \\___| |_| |_|  |\n"
    "|                                                             |\n"
    "| %-24s   Copyright (C) 2026 John Törnblom |\n"
    "'-------------------------------------------------------------'\n",
    VERSION_TAG);
  if(shell_banner_len >= (int)sizeof shell_banner) {
    shell_banner_len = sizeof shell_banner - 1;
  }
}


/**
 * Create the directory of path, if it does not exist (its parent must).
 **/
static void
shell_mkdir(const char *path) {
  char dir[PATH_MAX];
  const char *slash = strrchr(path, '/');

  if(slash && slash != path && slash - path < (long)sizeof dir) {
    memcpy(dir, path, slash - path);
    dir[slash - path] = 0;
    if(mkdir(dir, 0755) && errno != EEXIST) {
      LOG_PERROR("mkdir");
    }
  }
}


/**
 * Write busybox to the given fd, and make it executable.
 **/
static int
shell_install(int fd) {
  const unsigned char *p = busybox;
  size_t len = busybox_size;
  ssize_t r;

  while(len > 0) {
    if((r=write(fd, p, len)) < 0) {
      if(errno == EINTR) {
	continue;
      }
      LOG_PERROR("write");
      return -1;
    }
    p += r;
    len -= r;
  }

  if(fchmod(fd, 0755)) {
    LOG_PERROR("fchmod");
  }

  return 0;
}


int
shell_init(const char *path) {
  size_t n = strlen(path);
  int temp = 0;
  long maxfd;
  int fd;

  shell_banner_init();

  if((maxfd=sysconf(_SC_OPEN_MAX)) > 0) {
    shell_maxfd = maxfd;
  }

  if(n >= sizeof(shell_path)) {
    errno = ENAMETOOLONG;
    LOG_PERROR("shell_init");
    return -1;
  }
  strcpy(shell_path, path);

  if(n >= 6 && !strcmp(shell_path + n - 6, "XXXXXX")) {
    temp = 1;
    fd = mkstemp(shell_path);
  } else {
    shell_mkdir(shell_path);
    unlink(shell_path);
    fd = open(shell_path, O_WRONLY | O_CREAT | O_EXCL, 0755);
  }
  if(fd < 0) {
    LOG_PERROR("open");
    shell_path[0] = 0;
    return -1;
  }

  if(shell_install(fd)) {
    close(fd);
    unlink(shell_path);
    shell_path[0] = 0;
    return -1;
  }

  /* executing a file that is open for writing fails with ETXTBSY,
     so keep a read-only descriptor of the temporary file instead */
  if(temp) {
    if((shell_fd=open(shell_path, O_RDONLY)) < 0) {
      LOG_PERROR("open");
    } else if(fcntl(shell_fd, F_SETFD, FD_CLOEXEC)) {
      LOG_PERROR("fcntl");
    }
    if(unlink(shell_path)) {
      LOG_PERROR("unlink");
    }
    if(shell_fd < 0) {
      shell_path[0] = 0;
    }
  }

  if(close(fd)) {
    LOG_PERROR("close");
  }

  if(shell_path[0] && shell_fd < 0) {
    snprintf(shell_envstr, sizeof shell_envstr, "SHELL=%s", shell_path);
  }

  return shell_path[0] ? 0 : -1;
}


static int
shell_local(void) {
  return !access(LOCAL_SHELL, X_OK);
}


const char*
shell_env(void) {
  if(shell_local()) {
    return "SHELL=" LOCAL_SHELL;
  }
  return shell_envstr[0] ? shell_envstr : 0;
}


int
shell_exec(const char *cmd, char **envp) {
  char *largv[] = {"sh", "-l", "-c", (char*)cmd, 0};
  char *argv[] = {"sh", "-c", (char*)cmd, 0};
  struct sigaction sa = {
    .sa_handler = SIG_DFL
  };

  if(!cmd) {
    argv[1] = 0;
  }

  sigaction(SIGPIPE, &sa, 0);

  for(int fd=3; fd<shell_maxfd; fd++) {
    if(fd != shell_fd) {
      close(fd);
    }
  }

  if(!cmd && isatty(STDIN_FILENO) && shell_banner_len > 0) {
    write(STDOUT_FILENO, shell_banner, shell_banner_len);
  }

  if(shell_local()) {
    if(!cmd) {
      largv[2] = 0;
    }
    execve(LOCAL_SHELL, largv, envp);
  }

  if(shell_fd >= 0) {
    return fexecve(shell_fd, argv, envp);
  }

  if(!shell_path[0]) {
    errno = ENOENT;
    return -1;
  }

  return execve(shell_path, argv, envp);
}
