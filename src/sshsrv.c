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

#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>

#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <libssh/callbacks.h>
#include <libssh/server.h>
#include <libssh/sftp.h>
#include <libssh/sftpserver.h>

#include "log.h"
#include "sftp_wfile.h"
#include "sshsrv.h"
#include "shell.h"
#include "sys.h"


#define BUF_SIZE 0x8000
#define DRAIN_MAX 0x1000000
#define SESSION_END (SSH_CLOSED | SSH_CLOSED_ERROR)

/* Size of the socket buffers. The kernels of the consoles grow them to
   128 KiB at most, which limits the speed of a connection. */
#define SOCKBUF_SIZE 0x100000


/**
 * State of a channel, and of the child process that serves it.
 **/
typedef struct channel_ctx {
  struct channel_ctx *next;
  ssh_channel ch;
  struct ssh_channel_callbacks_struct cb;
  int outwatch;         // the child's stdout is in the event
  int errwatch;         // the child's stderr is in the event
  int outeof;           // the child's stdout reached EOF or failed
  int erreof;           // the child's stderr reached EOF or failed
  int done;             // the child has been reaped, and the channel closed
  pid_t pid;
  struct {
    socket_t master;
    socket_t slave;
    int failed;         // the client asked for a pty, but got none
  } pty;
  struct {
    socket_t stdin;
    socket_t stdout;
    socket_t stderr;
  } child;
  struct winsize winsize;
  char term[64];
  char envterm[70];
  sftp_session sftp;
  sftp_wfile_t *wfiles; // files being uploaded with SFTP
  ssh_event evt;
  int eof;              // the client will send no more data
  int inheld;           // libssh holds data that the child has yet to read
  int inwatch;          // waiting for the child's stdin to become writable
  char inbuf[BUF_SIZE]; // data for the child's stdin, read from libssh
  size_t inlen;
} channel_ctx_t;


/**
 * State of an SSH session, which may have several channels.
 **/
typedef struct session_ctx {
  ssh_event evt;
  channel_ctx_t *channels;
} session_ctx_t;


/**
 * Close the given fd, unless it is -1 already, and set it to -1.
 **/
static void
sshsrv_close(int *fd) {
  if(*fd != -1 && close(*fd)) {
    LOG_PERROR("close");
  }
  *fd = -1;
}


/**
 * Set O_NONBLOCK on the given fd.
 **/
static int
sshsrv_set_nonblock(int fd) {
  int flags;

  if((flags=fcntl(fd, F_GETFL)) == -1 ||
     fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
    LOG_PERROR("fcntl");
    return -1;
  }

  return 0;
}


/**
 * The child's stdin became writable. The session loop does the work.
 **/
static int
sshsrv_on_child_stdin(socket_t fd, int revents, void *ctx) {
  return 0;
}


/**
 * Start or stop waiting for the child's stdin to become writable.
 **/
static void
sshsrv_watch_stdin(channel_ctx_t *cctx, int on) {
  if(on && !cctx->inwatch) {
    if(ssh_event_add_fd(cctx->evt, cctx->child.stdin, POLLOUT,
			sshsrv_on_child_stdin, cctx) != SSH_OK) {
      LOG_STDERR("%s\n", "ssh_event_add_fd failed");
      return;
    }
    cctx->inwatch = 1;
  } else if(!on && cctx->inwatch) {
    ssh_event_remove_fd(cctx->evt, cctx->child.stdin);
    cctx->inwatch = 0;
  }
}


/**
 * Close the child's stdin, and drop any data still pending for it.
 **/
static void
sshsrv_close_stdin(channel_ctx_t *cctx) {
  if(cctx->child.stdin == -1) {
    return;
  }

  sshsrv_watch_stdin(cctx, 0);
  sshsrv_close(&cctx->child.stdin);
  cctx->inheld = 0;
  cctx->inlen = 0;
}


/**
 * Close all fds of a channel, none of which may be in the event but stdin.
 **/
static void
sshsrv_close_fds(channel_ctx_t *cctx) {
  sshsrv_close_stdin(cctx);
  sshsrv_close(&cctx->child.stdout);
  sshsrv_close(&cctx->child.stderr);
  sshsrv_close(&cctx->pty.master);
  sshsrv_close(&cctx->pty.slave);
}


/**
 * Write what libssh holds to the child's stdin. Not for use in callbacks, as reading handles packets.
 **/
static void
sshsrv_flush_stdin(ssh_channel ch, channel_ctx_t *cctx) {
  ssize_t n;

  while(cctx->child.stdin != -1) {
    if(!cctx->inlen) {
      n = ssh_channel_read_nonblocking(ch, cctx->inbuf, sizeof(cctx->inbuf), 0);
      if(n <= 0) {
	cctx->inheld = 0;
	sshsrv_watch_stdin(cctx, 0);
	if(cctx->eof) {
	  sshsrv_close_stdin(cctx);
	}
	return;
      }
      cctx->inlen = n;
    }

    if((n=write(cctx->child.stdin, cctx->inbuf, cctx->inlen)) < 0) {
      if(errno == EAGAIN || errno == EWOULDBLOCK) {
	sshsrv_watch_stdin(cctx, 1);
      } else {
	sshsrv_close_stdin(cctx);
      }
      return;
    }

    memmove(cctx->inbuf, cctx->inbuf + n, cctx->inlen - n);
    cctx->inlen -= n;
  }
}


/**
 * The environment for a child, to be freed: ours, with the client's TERM, and SHELL for popen() and system().
 **/
static char**
sshsrv_env(channel_ctx_t *cctx) {
  extern char **environ;
  const char *shell = shell_env();
  char **envp;
  size_t n = 0;

  while(environ[n]) {
    n++;
  }
  if(!(envp=calloc(n + 3, sizeof(char*)))) {
    LOG_PERROR("calloc");
    return 0;
  }

  n = 0;
  for(char **e=environ; *e; e++) {
    if(strncmp(*e, "TERM=", 5) && !(shell && !strncmp(*e, "SHELL=", 6))) {
      envp[n++] = *e;
    }
  }
  if(shell) {
    envp[n++] = (char*)shell;
  }
  if(cctx->term[0]) {
    snprintf(cctx->envterm, sizeof(cctx->envterm), "TERM=%s", cctx->term);
    envp[n++] = cctx->envterm;
  }

  return envp;
}


/**
 * Run a command (or if it is NULL, a shell) in a child, on the channel's pty if it has one, or else the given fds.
 **/
static int
sshsrv_fork(channel_ctx_t *cctx, const char *cmd, int in, int out, int err) {
  char **envp;
  pid_t pid;

  // before fork(), as the child of a threaded process must not allocate memory
  if(!(envp=sshsrv_env(cctx))) {
    return -1;
  }

  // don't let the child inherit (and later emit) buffered log output
  fflush(0);

  if(!(pid=fork())) {
    if(cctx->pty.slave != -1) {
      if(sys_login_tty(cctx->pty.slave)) {
	_exit(EXIT_FAILURE);
      }
    } else if(dup2(in, STDIN_FILENO) < 0 || dup2(out, STDOUT_FILENO) < 0 ||
	      dup2(err, STDERR_FILENO) < 0) {
      _exit(EXIT_FAILURE);
    }

    // closes all other fds
    shell_exec(cmd, envp);
    _exit(127);
  }

  free(envp);
  if(pid < 0) {
    LOG_PERROR("fork");
    return -1;
  }
  cctx->pid = pid;

  return 0;
}


/**
 * Run a command on the channel's pty.
 **/
static int
sshsrv_spawn_pty(channel_ctx_t *cctx, const char *cmd) {
  if((cctx->child.stdin=dup(cctx->pty.master)) < 0 ||
     (cctx->child.stdout=dup(cctx->pty.master)) < 0) {
    LOG_PERROR("dup");
    return -1;
  }

  if(sshsrv_fork(cctx, cmd, -1, -1, -1)) {
    return -1;
  }
  sshsrv_close(&cctx->pty.slave);

  return 0;
}


/**
 * Run a command on pipes.
 **/
static int
sshsrv_spawn_nopty(channel_ctx_t *cctx, const char *cmd) {
  int in[2] = {-1, -1};
  int out[2] = {-1, -1};
  int err[2] = {-1, -1};
  int ret = -1;

  if(pipe(in) || pipe(out) || pipe(err)) {
    LOG_PERROR("pipe");
  } else {
    ret = sshsrv_fork(cctx, cmd, in[0], out[1], err[1]);
  }

  sshsrv_close(&in[0]);
  sshsrv_close(&out[1]);
  sshsrv_close(&err[1]);
  cctx->child.stdin = in[1];
  cctx->child.stdout = out[0];
  cctx->child.stderr = err[0];

  return ret;
}


/**
 * Run a command (or if it is NULL, a shell) for a channel, which can have only one.
 **/
static int
sshsrv_spawn(channel_ctx_t *cctx, const char *cmd) {
  int err;

  if(cctx->pid > 0) {
    return SSH_ERROR;
  }

  if(cctx->pty.master != -1) {
    err = sshsrv_spawn_pty(cctx, cmd);
  } else {
    err = sshsrv_spawn_nopty(cctx, cmd);
  }

  if(err) {
    sshsrv_close_fds(cctx);
    return SSH_ERROR;
  }
  sshsrv_set_nonblock(cctx->child.stdin);

  return SSH_OK;
}


/**
 * Pass output from the child's stdout to the channel.
 **/
static int
sshsrv_on_child_stdout(socket_t fd, int revents, void *ctx) {
  channel_ctx_t* cctx = (channel_ctx_t*)ctx;
  char buf[BUF_SIZE];
  int n;

  if((n=read(fd, buf, BUF_SIZE)) > 0) {
    if(ssh_channel_write(cctx->ch, buf, n) == SSH_ERROR) {
      return -1;
    }
  } else if(n == 0 || (errno != EAGAIN && errno != EINTR)) {
    // removed from the event by the session loop, so it does not spin
    cctx->outeof = 1;
  }

  return n;
}


/**
 * Pass output from the child's stderr to the channel.
 **/
static int
sshsrv_on_child_stderr(socket_t fd, int revents, void *ctx) {
  channel_ctx_t* cctx = (channel_ctx_t*)ctx;
  char buf[BUF_SIZE];
  int n;

  if((n=read(fd, buf, BUF_SIZE)) > 0) {
    if(ssh_channel_write_stderr(cctx->ch, buf, n) == SSH_ERROR) {
      return -1;
    }
  } else if(n == 0 || (errno != EAGAIN && errno != EINTR)) {
    cctx->erreof = 1;
  }

  return n;
}


/**
 * Write data from the client to the child's stdin, or to the SFTP server. Returns how much was taken.
 **/
static int
sshsrv_on_data_request(ssh_session ses, ssh_channel ch, void *data, uint32_t len,
		      int is_stderr, void *ctx) {
  channel_ctx_t* cctx = (channel_ctx_t*)ctx;
  int n;

  if(cctx->sftp) {
    return sftp_wfile_on_data(&cctx->sftp, &cctx->wfiles, ch, data, len,
			      is_stderr);
  }

  if(!len || cctx->pid < 1 || kill(cctx->pid, 0) < 0) {
    return 0;
  }

  // stdin has been closed, drop the data
  if(cctx->child.stdin == -1) {
    return len;
  }

  // earlier data is still waiting
  if(cctx->inheld) {
    return 0;
  }

  if((n=write(cctx->child.stdin, (char *)data, len)) < 0) {
    if(errno != EAGAIN && errno != EWOULDBLOCK) {
      sshsrv_close_stdin(cctx);
      return len;
    }
    n = 0;
  }

  // the child is not reading right now
  if(n < len) {
    cctx->inheld = 1;
  }

  return n;
}


/**
 * The client will send no more data.
 **/
static void
sshsrv_on_eof(ssh_session ses, ssh_channel ch, void *ctx) {
  channel_ctx_t* cctx = (channel_ctx_t*)ctx;

  cctx->eof = 1;

  // if data is still pending, sshsrv_flush_stdin() closes stdin later
  if(!cctx->inheld) {
    sshsrv_close_stdin(cctx);
  }
}


/**
 * The client wants a terminal.
 **/
static int
sshsrv_on_pty_request(ssh_session ses, ssh_channel ch, const char *term,
		     int cols, int rows, int py, int px, void *ctx) {
  channel_ctx_t* cctx = (channel_ctx_t*)ctx;

  // allow only one pty per channel
  if(cctx->pty.master != -1 || cctx->pid > 0) {
    return SSH_ERROR;
  }

  cctx->winsize.ws_row    = rows;
  cctx->winsize.ws_col    = cols;
  cctx->winsize.ws_xpixel = px;
  cctx->winsize.ws_ypixel = py;

  if(term) {
    snprintf(cctx->term, sizeof(cctx->term), "%s", term);
  }

  if(sys_openpty(&cctx->pty.master, &cctx->pty.slave, 0, 0, &cctx->winsize)) {
    LOG_PERROR("sys_openpty");
    cctx->pty.failed = 1;
    return SSH_ERROR;
  }

  return SSH_OK;
}


/**
 * The client's terminal has changed its size.
 **/
static int
sshsrv_on_pty_resize(ssh_session ses, ssh_channel ch, int cols, int rows,
		    int py, int px, void *ctx) {
  channel_ctx_t* cctx = (channel_ctx_t*)ctx;

  cctx->winsize.ws_row    = rows;
  cctx->winsize.ws_col    = cols;
  cctx->winsize.ws_xpixel = px;
  cctx->winsize.ws_ypixel = py;

  if(cctx->pty.master == -1) {
    return SSH_ERROR;
  }

  if(ioctl(cctx->pty.master, TIOCSWINSZ, &cctx->winsize)) {
    LOG_PERROR("ioctl");
    return SSH_ERROR;
  }

  return SSH_OK;
}


/**
 * The client wants an interactive shell.
 **/
static int
sshsrv_on_shell_request(ssh_session ses, ssh_channel ch, void *ctx) {
  channel_ctx_t* cctx = (channel_ctx_t*)ctx;

  // without a pty (the PS5 has none), the shell only shows a prompt if told to
  return sshsrv_spawn(cctx, cctx->pty.failed ? "exec sh -i" : 0);
}


/**
 * The client wants to run a command.
 **/
static int
sshsrv_on_exec_request(ssh_session ses, ssh_channel ch, const char *cmd,
		      void *ctx) {
  return sshsrv_spawn((channel_ctx_t*)ctx, cmd);
}


/**
 * The client wants a subsystem, e.g. SFTP.
 **/
static int
sshsrv_on_subsys_request(ssh_session ses, ssh_channel ch, const char *subsys,
			void *ctx) {
  channel_ctx_t* cctx = (channel_ctx_t*)ctx;

  if(!strcmp(subsys, "sftp")) {
    return sftp_channel_default_subsystem_request(ses, ch, subsys, &cctx->sftp);
  }

  return SSH_ERROR;
}


/**
 * Any login is accepted.
 **/
static int
sshsrv_on_server_pw_auth(ssh_session ses, const char *user, const char *pass,
			void *ctx) {
  return SSH_AUTH_SUCCESS;
}


static int
sshsrv_on_server_pk_auth(ssh_session ses, const char *user,
			struct ssh_key_struct *pk, char sigstate, void *ctx) {
  return SSH_AUTH_SUCCESS;
}


static int
sshsrv_on_server_no_auth(ssh_session ses, const char *user, void *ctx) {
  return SSH_AUTH_SUCCESS;
}


/**
 * A new session channel, with its own context.
 **/
static ssh_channel
sshsrv_on_server_ch_open(ssh_session ses, void *ctx) {
  session_ctx_t* sctx = (session_ctx_t*)ctx;
  channel_ctx_t* cctx;

  if(!(cctx=calloc(1, sizeof(channel_ctx_t)))) {
    LOG_PERROR("calloc");
    return 0;
  }
  if(!(cctx->ch=ssh_channel_new(ses))) {
    LOG_STDERR("ssh_channel_new: %s\n", ssh_get_error(ses));
    free(cctx);
    return 0;
  }

  cctx->evt          = sctx->evt;
  cctx->pty.master   = -1;
  cctx->pty.slave    = -1;
  cctx->child.stdin  = -1;
  cctx->child.stdout = -1;
  cctx->child.stderr = -1;

  ssh_callbacks_init(&cctx->cb);
  cctx->cb.userdata                           = cctx;
  cctx->cb.channel_pty_request_function       = sshsrv_on_pty_request;
  cctx->cb.channel_pty_window_change_function = sshsrv_on_pty_resize;
  cctx->cb.channel_shell_request_function     = sshsrv_on_shell_request;
  cctx->cb.channel_exec_request_function      = sshsrv_on_exec_request;
  cctx->cb.channel_data_function              = sshsrv_on_data_request;
  cctx->cb.channel_eof_function               = sshsrv_on_eof;
  cctx->cb.channel_subsystem_request_function = sshsrv_on_subsys_request;
  ssh_set_channel_callbacks(cctx->ch, &cctx->cb);

  cctx->next = sctx->channels;
  sctx->channels = cctx;

  return cctx->ch;
}


/**
 * Pass what is left of the child's output to the channel, without waiting for more.
 **/
static void
sshsrv_drain(socket_t fd, ssh_channel ch, int is_stderr) {
  char buf[BUF_SIZE];
  size_t total = 0;
  ssize_t n;

  if(sshsrv_set_nonblock(fd)) {
    return;
  }

  while(total < DRAIN_MAX && (n=read(fd, buf, sizeof(buf))) > 0) {
    if(is_stderr) {
      n = ssh_channel_write_stderr(ch, buf, n);
    } else {
      n = ssh_channel_write(ch, buf, n);
    }
    if(n == SSH_ERROR) {
      return;
    }
    total += n;
  }
}


/**
 * Name of a signal as used in exit-signal requests.
 **/
static const char*
sshsrv_signame(int sig, char *buf, size_t size) {
  switch(sig) {
  case SIGABRT: return "ABRT";
  case SIGALRM: return "ALRM";
  case SIGFPE:  return "FPE";
  case SIGHUP:  return "HUP";
  case SIGILL:  return "ILL";
  case SIGINT:  return "INT";
  case SIGKILL: return "KILL";
  case SIGPIPE: return "PIPE";
  case SIGQUIT: return "QUIT";
  case SIGSEGV: return "SEGV";
  case SIGTERM: return "TERM";
  case SIGUSR1: return "USR1";
  case SIGUSR2: return "USR2";
  }

  // use same defaults as openssh
  snprintf(buf, size, "%d@openssh.com", sig);

  return buf;
}


/**
 * Start passing the child's output to the channel.
 **/
static void
sshsrv_watch_child(channel_ctx_t* cctx) {
  if(cctx->child.stdout != -1 && !cctx->outwatch && !cctx->outeof) {
    if(ssh_event_add_fd(cctx->evt, cctx->child.stdout, POLLIN,
			sshsrv_on_child_stdout, cctx) != SSH_OK) {
      LOG_STDERR("%s\n", "ssh_event_add_fd failed");
      ssh_channel_close(cctx->ch);
      return;
    }
    cctx->outwatch = 1;
  }

  if(cctx->child.stderr != -1 && !cctx->errwatch && !cctx->erreof) {
    if(ssh_event_add_fd(cctx->evt, cctx->child.stderr, POLLIN,
			sshsrv_on_child_stderr, cctx) != SSH_OK) {
      LOG_STDERR("%s\n", "ssh_event_add_fd failed");
      ssh_channel_close(cctx->ch);
      return;
    }
    cctx->errwatch = 1;
  }
}


/**
 * Stop passing the child's output to the channel: all of it, or only what reached EOF.
 **/
static void
sshsrv_unwatch_child(channel_ctx_t* cctx, int all) {
  if(cctx->outwatch && (all || cctx->outeof)) {
    ssh_event_remove_fd(cctx->evt, cctx->child.stdout);
    cctx->outwatch = 0;
  }
  if(cctx->errwatch && (all || cctx->erreof)) {
    ssh_event_remove_fd(cctx->evt, cctx->child.stderr);
    cctx->errwatch = 0;
  }
}


/**
 * End the channel of a child that has exited (res is its pid), or the child of a closed channel (res is 0).
 **/
static void
sshsrv_end_child(channel_ctx_t* cctx, pid_t res, int status) {
  ssh_channel ch = cctx->ch;
  char signame[32];
  const char *sig;

  // unregister before closing, a closed fd in the event breaks every poll
  sshsrv_unwatch_child(cctx, 1);

  if(ssh_channel_is_open(ch)) {
    if(cctx->child.stdout != -1) {
      sshsrv_drain(cctx->child.stdout, ch, 0);
    }
    if(cctx->child.stderr != -1) {
      sshsrv_drain(cctx->child.stderr, ch, 1);
    }
  }

  sshsrv_close_fds(cctx);

  // give the child a moment to notice (SIGHUP or SIGPIPE), then kill it, and reap it either way
  for(int i=0; !res && i<10; i++) {
    if(!(res=waitpid(cctx->pid, &status, WNOHANG))) {
      usleep(100000);
    }
  }
  if(!res) {
    kill(cctx->pid, SIGKILL);
    res = waitpid(cctx->pid, &status, 0);
  }

  if(res == cctx->pid && ssh_channel_is_open(ch)) {
    if(WIFEXITED(status)) {
      ssh_channel_request_send_exit_status(ch, WEXITSTATUS(status));
    } else if(WIFSIGNALED(status)) {
      sig = sshsrv_signame(WTERMSIG(status), signame, sizeof(signame));
      ssh_channel_request_send_exit_signal(ch, sig, WCOREDUMP(status) ? 1 : 0,
					   "", "");
    }
  }

  if(ssh_channel_is_open(ch)) {
    ssh_channel_send_eof(ch);
    ssh_channel_close(ch);
  }

  cctx->done = 1;
}


/**
 * Serve a channel for one round of the session loop. Returns non-zero once it can be freed.
 **/
static int
sshsrv_serve_channel(channel_ctx_t* cctx) {
  int status = 0;
  pid_t res;

  sftp_wfile_flush_idle(cctx->wfiles);

  if(cctx->sftp && cctx->eof && ssh_channel_is_open(cctx->ch)) {
    ssh_channel_request_send_exit_status(cctx->ch, 0);
    ssh_channel_send_eof(cctx->ch);
    ssh_channel_close(cctx->ch);
  }

  if(cctx->pid > 0 && !cctx->done) {
    sshsrv_watch_child(cctx);
    sshsrv_unwatch_child(cctx, 0);

    if(cctx->inheld) {
      sshsrv_flush_stdin(cctx->ch, cctx);
    }

    if((res=waitpid(cctx->pid, &status, WNOHANG))) {
      sshsrv_end_child(cctx, res, status);
    } else if(!ssh_channel_is_open(cctx->ch)) {
      sshsrv_end_child(cctx, 0, 0);
    }
  }

  return !ssh_channel_is_open(cctx->ch) && (cctx->pid <= 0 || cctx->done);
}


/**
 * Check if a channel's child has closed its output, so it is about to exit.
 **/
static int
sshsrv_is_exiting(channel_ctx_t* cctx) {
  return cctx->pid > 0 && !cctx->done &&
    (cctx->child.stdout == -1 || cctx->outeof) &&
    (cctx->child.stderr == -1 || cctx->erreof);
}


/**
 * Free a channel, and end its child if that is still running.
 **/
static void
sshsrv_free_channel(channel_ctx_t* cctx) {
  if(cctx->pid > 0 && !cctx->done) {
    sshsrv_end_child(cctx, 0, 0);
  }

  // a pty that was requested, but never used by a child
  sshsrv_close_fds(cctx);

  sftp_wfile_close_all(&cctx->wfiles);
  if(cctx->sftp) {
    sftp_server_free(cctx->sftp);
  }

  ssh_channel_free(cctx->ch);
  free(cctx);
}


/**
 * Serve all channels of a session, until the client disconnects.
 **/
static void
sshsrv_serve_session(ssh_event evt, ssh_session ses) {
  struct ssh_server_callbacks_struct srv_cb = {0};
  session_ctx_t sctx = {0};
  channel_ctx_t **pp;
  channel_ctx_t *cctx;
  int timeout = 1000;

  sctx.evt = evt;

  ssh_callbacks_init(&srv_cb);
  srv_cb.userdata                              = &sctx;
  srv_cb.auth_none_function                    = sshsrv_on_server_no_auth;
  srv_cb.auth_password_function                = sshsrv_on_server_pw_auth;
  srv_cb.auth_pubkey_function                  = sshsrv_on_server_pk_auth;
  srv_cb.channel_open_request_session_function = sshsrv_on_server_ch_open;
  ssh_set_server_callbacks(ses, &srv_cb);

  if(ssh_handle_key_exchange(ses) != SSH_OK) {
    LOG_STDERR("ssh_handle_key_exchange: %s\n", ssh_get_error(ses));
    return;
  }

  ssh_event_add_session(evt, ses);
  ssh_set_auth_methods(ses, SSH_AUTH_METHOD_NONE | SSH_AUTH_METHOD_PASSWORD |
		       SSH_AUTH_METHOD_PUBLICKEY);

  // the timeout is for children that exit while a background job keeps their output open
  while(!(ssh_get_status(ses) & SESSION_END)) {
    if(ssh_event_dopoll(evt, timeout) == SSH_ERROR) {
      break;
    }

    // nothing wakes the loop when a child exits, so look again soon if one is about to
    timeout = 1000;
    for(pp=&sctx.channels; (cctx=*pp);) {
      if(sshsrv_serve_channel(cctx)) {
	*pp = cctx->next;
	sshsrv_free_channel(cctx);
      } else {
	if(sshsrv_is_exiting(cctx)) {
	  timeout = 10;
	}
	pp = &cctx->next;
      }
    }
  }

  while((cctx=sctx.channels)) {
    sctx.channels = cctx->next;
    sshsrv_free_channel(cctx);
  }
}


/**
 * Each session has its own thread.
 **/
static void*
sshsrv_on_session_thread(void* arg) {
  ssh_session ses = (ssh_session)arg;
  ssh_event evt;

  if((evt=ssh_event_new())) {
    sshsrv_serve_session(evt, ses);
    ssh_event_free(evt);
  } else {
    LOG_PERROR("ssh_event_new");
  }

  ssh_disconnect(ses);
  ssh_free(ses);

  return 0;
}


/**
 * Set the sizes of the socket buffers of the listening socket, which accepted
 * sockets inherit.
 **/
static void
sshsrv_tune_listener(int fd) {
  int size = SOCKBUF_SIZE;

  if(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) ||
     setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size))) {
    LOG_PERROR("setsockopt");
  }
}


int
sshsrv_serve(const char* bind_addr, const char* bind_port,
	    const char* host_rsa_key) {
  ssh_session ses;
  ssh_bind bnd;
  pthread_t trd;
  int err;

  signal(SIGPIPE, SIG_IGN);

  if((err=ssh_init()) < 0) {
    LOG_STDERR("ssh_init: %d\n", err);
    return -1;
  }

  if(!((bnd=ssh_bind_new()))) {
    LOG_PERROR("ssh_bind_new");
    ssh_finalize();
    return -1;
  }

  ssh_bind_options_set(bnd, SSH_BIND_OPTIONS_BINDADDR, bind_addr);
  ssh_bind_options_set(bnd, SSH_BIND_OPTIONS_BINDPORT_STR, bind_port);
  ssh_bind_options_set(bnd, SSH_BIND_OPTIONS_HOSTKEY, "ssh-rsa");

  if(ssh_bind_options_set(bnd, SSH_BIND_OPTIONS_IMPORT_KEY_STR,
			  host_rsa_key) != SSH_OK ||
     ssh_bind_listen(bnd) < 0) {
    LOG_STDERR("ssh_bind_listen: %s\n", ssh_get_error(bnd));
    ssh_bind_free(bnd);
    ssh_finalize();
    return -1;
  }
  sshsrv_tune_listener(ssh_bind_get_fd(bnd));

  while(1) {
    if(!((ses=ssh_new()))) {
      LOG_PERROR("ssh_new");
      break;
    }

    if(ssh_bind_accept(bnd, ses) == SSH_ERROR) {
      LOG_STDERR("ssh_bind_accept: %s\n", ssh_get_error(bnd));
      ssh_disconnect(ses);
      ssh_free(ses);
      break;
    }

    if(pthread_create(&trd, NULL, sshsrv_on_session_thread, ses)) {
      LOG_PERROR("pthread_create");
      ssh_disconnect(ses);
      ssh_free(ses);
      break;
    }

    pthread_detach(trd);
  }

  ssh_bind_free(bnd);
  ssh_finalize();

  return 0;
}
