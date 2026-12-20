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

#pragma once

#include <stdint.h>

#include <libssh/sftp.h>


/**
 * A file that the client has opened for writing only.
 **/
typedef struct sftp_wfile sftp_wfile_t;


/**
 * Handle data from an SFTP client. Returns how much was taken, or SSH_ERROR.
 *
 * Files opened for writing only are served here, so that their writes can be
 * merged into large ones. Everything else is passed on to libssh.
 **/
int sftp_wfile_on_data(sftp_session *sftp, sftp_wfile_t **files,
		       ssh_channel ch, void *data, uint32_t len,
		       int is_stderr);


/**
 * Write out data that has been held for a while without new writes.
 **/
void sftp_wfile_flush_idle(sftp_wfile_t *files);


/**
 * Write out and close all files.
 **/
void sftp_wfile_close_all(sftp_wfile_t **files);
