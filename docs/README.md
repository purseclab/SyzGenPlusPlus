# INFUZE
INFUZE: Dependency Inference for Augmenting Kernel Driver Fuzzing

## Requirements

- The installer supports Linux hosts with Python 3.13 or newer and uses angr 10.0.8.
- VM debugger integration also imports `angr_targets.concrete` from the [angr-targets package](https://github.com/angr/angr-targets).
- Supply your own Syzkaller checkout with `--syzkaller /path/to/syzkaller` when generating a project config. Commands that generate test cases or analyze dependencies use the checkout’s `bin/syz-syzgen`.

## How to install and run
Please refer to [Linux](linux.md).

## Generate Syzlang from a declared module ABI

Run `ko2syzlang.py` from the repository root with the installed Python environment. It verifies callback symbols in a little-endian 64-bit ELF module and renders the device interface as Syzlang.

```bash
python ko2syzlang.py linux/drivers/syzgen_hook/hook.ko \
  --device /sys/kernel/debug/hook \
  --symbol open=hook_open \
  --symbol release=hook_release \
  --symbol mmap=hook_mmap \
  --symbol unlocked_ioctl=hook_ioctl \
  --ioctl '0x636f:ptr[in, int32]' \
  --output hook.txt
```

- `--device` sets the absolute path in the generated `openat` declaration. The script also emits `close` using the same device FD type.
- Repeat `--symbol OP=SYMBOL` for each callback to validate. Supported operations are `open`, `release`, `read`, `write`, `mmap`, and `unlocked_ioctl`. The aliases `close` and `ioctl` map to `release` and `unlocked_ioctl`. The module must contain a symbol table.
- For fixed ioctl commands, supply each documented number and optional argument type with `--ioctl NUMBER[:TYPE]`. The argument defaults to `intptr`. With an ioctl callback and no command numbers, the script emits a generic `ioctl` declaration. Callback symbols are used for validation, while command numbers and argument types come from the supplied ABI.
- Omit `--output` to write Syzlang to standard output. Use `--name` to override the module basename or `--kernel /path/to/vmlinux` to check the kernel ELF architecture against the module.
