# sshsrv

An SSH server for jailbroken PS4 and PS5 consoles, with a shell and common Unix
tools from an embedded [BusyBox](https://busybox.net). It also runs on Linux.

**Warning:** sshsrv accepts any login, and every copy uses the same host
key. Only run it on a network you trust.

The PS5 has no pseudo terminals, so its shell lacks line editing, job control and
full-screen programs.

## Download
A prebuilt `sshsrv-ps4.self` and `sshsrv-ps5.self` are attached to each
[release](https://github.com/libre-sce-dev/sshsrv/releases).

## Building
You'll need the homebrew SDK of [LibreSCE](https://github.com/libre-sce-dev/sdk)
with the libraries from [packages-sdk](https://github.com/LibreSCE/packages-sdk#installing).
For the PS4:
```sh
git clone --recurse-submodules https://github.com/libre-sce-dev/sshsrv.git
cd sshsrv
export LIBRE_SCE_SDK=/opt/libre-sce-sdk
make -f Makefile.ps4
```

For the PS5, use `Makefile.ps5`.
For Linux, install libssh 0.11 or later and run `make -f Makefile.linux`.

## Usage
Build sshsrv and send it to a payload loader on the console, listening on
port 9021:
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
