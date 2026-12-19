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

#include <stdlib.h>
#include <unistd.h>

#include "sshsrv.h"
#include "sys.h"


/**
 * Host configuration.
 **/
static const char host_addr[] = "0.0.0.0";
static const char host_port[] = "22";
static const char host_rsa_key[] =
  "-----BEGIN RSA PRIVATE KEY-----\n"					\
  "MIIEpAIBAAKCAQEAp960uBHJKILz1s6oLEhYnpZUAix3ktU472wb42yzULjIAXVx\n"	\
  "TKoBJd8gFmRtaB4XXR897Q0IfndPG9iPONYlcUq6Cf0RvL6ZfYo22WoYKtrpoy7B\n"	\
  "wGCWAfAY0HGTkZa/R72YonaOm73Mr72o7OCSuxu1dP+PTnKRqLz+WveNbG4D7Fyy\n"	\
  "/MXLAx5PeT/FBm4rwZcOfLpym0mrdy3giR0vKNwZvkQuOL0goafgI3WVVyUVfHaQ\n"	\
  "UOi/ibTviJ3wwV4rzzEgv+UryovInZfcbL+IDRA1CaO3u0tsZaFWcSyalF5pUafO\n"	\
  "FR66wHKBtgrGqp22zIXMgiYwWYd5cvgw4vd5LwIDAQABAoIBAACfV8Yy8q7+xU6v\n"	\
  "l3oKjqGP5yHW7l6SAdMJcJUISyXqeXtf5xqkqrpsOF884hb3vZhvzDf7y2NEp/tv\n"	\
  "cyB/0sW3xDbTRGSRxFnt0ERAG3TVOPaM7tT6xrOdI0pqkWSBzZXDgzRfAipbqs2g\n"	\
  "A2dVcdXVxXd4lxxwWk/o23yU3GZhhIJWDtuxHUQXbf6r9S0J7QZzXTAzeu2l0B/J\n"	\
  "4GKbgWhYFZ67RopTjAeAuWbWe17Tr2mqIibzJkN1thZRQzJhVPmKjXC7nEWCVkx0\n"	\
  "FK8FcIIZ31tiZyChtVXgMAHRUTuIH0a0vMWxvmXiqDejNuYn7dnuKUleUAnJ9Z5u\n"	\
  "zNGo5QECgYEA181ctTqo2QYaw5PVulwf8+ofu/Sg5hC8KLgq6HjQpRmDm49sboYU\n"	\
  "Pkso91rMyNzbUDCNoLYNXmPszABy+JzGAjtrrjgbNTKn0Zr6vD+PXqHE7KIglfjM\n"	\
  "AXpfYuUt6zReR8UoNGbSmyNwQUSyMiqyYkwAy/jJpOFpGK3m24SIaa8CgYEAxyOr\n"	\
  "gbWABLwEgk7QZDdd9AVo9CzLdC0QYoHoctAmmPemfVLFjYykS6KbdE6TgmhR8jp6\n"	\
  "gwHIMRkql2LtUx7FFr92dFY4k3BFFtX3lQHdbmFpWgsOtTaOM4WSJACXY66joCZL\n"	\
  "eZ8BOldrfknpZcFqy7IFTOJHC+OT8K+ObzjPSIECgYEAn+Zauy4rziLn0eLIir2Y\n"	\
  "L3Na8DnivpXH1aQgpwBeGPc+vRUYkwxmE4I9aIqvEmYTWuefCWXbogUIgGAU0IHZ\n"	\
  "de3xa7XG8zQFhRoAj1vJL6VN9MhsvLMM9ktmQjDuRUkYUrWThMBrbOhlVPdB0kow\n"	\
  "wwTt0jUVtEYRSWgRlrYtHaECgYBQIJgn7uH+BbFCxXewe17Ai1S5uzR6II/RMzhW\n"	\
  "yk5dinhhQObgl9Cb5mfqmptcA6HFd6ZIBHWK2/d5RoL7yQvApXWCRhcprCkAkUO3\n"	\
  "nzJ78ZI0evKGE9eP/5TYC6zenSyVihMgcsxJr1c/T3osSXExWQYs83dm30FtvRXw\n"	\
  "xskRAQKBgQDTOkQESc7ZxGgvbxHllwGqZZpp0TCLeFE31gfY8gVxroGKTUyf0EjF\n"	\
  "JooeepNAKiqU+rpvhP32aZMH8+HdfJ51F/E1YZkezTXAuvqErbW1J3ZcM4W14bM1\n"	\
  "GPcIhW3JOIZEbKCDbQgxzd0W2L3X8lqhFx9gmFUbA8DrtJRWIavaZQ==\n"		\
  "-----END RSA PRIVATE KEY-----\n";


int
main(void) {
  if(sys_init()) {
    return EXIT_FAILURE;
  }

  while(1) {
    sshsrv_serve(host_addr, host_port, host_rsa_key);
    sleep(3);
  }

  return 0;
}
