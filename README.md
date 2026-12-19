# sshsrv

An SSH server for jailbroken PS4 and PS5 consoles, with a shell and common Unix
tools from an embedded [BusyBox](https://busybox.net). It also runs on Linux.

**Warning:** sshsrv accepts any login, and every copy uses the same host
key. Only run it on a network you trust.

The PS5 has no pseudo terminals, so its shell lacks line editing, job control and
full-screen programs.

## Download
Each [release](https://github.com/libre-sce-dev/sshsrv/releases) has two files
per console:

| File | Use |
|---|---|
| `sshsrv-ps4.elf`, `sshsrv-ps5.elf` | payload, for ELF loaders |
| `sshsrv-ps4.self`, `sshsrv-ps5.self` | homebrew program, for loaders that accept SELF files |

## Building
You'll need the homebrew and the payload SDK of
[LibreSCE](https://github.com/libre-sce-dev/sdk), with the libraries from its
[pacbrew](https://github.com/libre-sce-dev/pacbrew). For the PS4:
```sh
git clone --recurse-submodules https://github.com/libre-sce-dev/sshsrv.git
cd sshsrv
export PS4_HOMEBREW_SDK=/opt/ps4-homebrew-sdk
export PS4_PAYLOAD_SDK=/opt/ps4-payload-sdk
make -f Makefile.ps4
```

For the PS5, set `PS5_HOMEBREW_SDK` and `PS5_PAYLOAD_SDK`, and use `Makefile.ps5`.
For Linux, install libssh 0.11 or later and run `make -f Makefile.linux`.

## Usage
Send one of the files to a loader on the console, listening on port 9021. To
build and send the homebrew program:
```sh
make -f Makefile.ps4 test PS4_HOST=<ps4-ip>
make -f Makefile.ps5 test PS5_HOST=<ps5-ip>
```

Then connect with any user name and password:
```sh
ssh <console-ip>
```

## License
GPL-3.0-or-later. BusyBox is GPL-2.0-only.
