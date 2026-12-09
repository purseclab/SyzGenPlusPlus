# INFUZE
INFUZE: Dependency Inference for Augmenting Kernel Driver Fuzzing

## Requirements

- Linux hosts, including Android config generation, require Python 3.13 or newer with the `venv` module.
- The legacy macOS setup uses Python 3.8 or newer and a patched CLE 9.2.7.
- Supply your own Syzkaller checkout with `--syzkaller /path/to/syzkaller` when generating a project config. Commands that generate test cases or analyze dependencies use the checkout’s `bin/syz-syzgen`.

## How to install and run
Please refer to [Linux](linux.md) and [MacOS](macos.md).
