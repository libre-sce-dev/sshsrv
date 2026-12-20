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

#pragma once

struct winsize;
struct termios;

int sys_init(void);

/**
 * Prepare a listening socket for fast transfers.
 **/
void sys_tune_listener(int fd);

int sys_login_tty(int fd);

int sys_openpty(int *master, int *slave, char *name,
		const struct termios *termp, const struct winsize *winp);
