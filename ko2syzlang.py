"""Render declared Linux device operations as Syzlang after checking module symbols."""

import argparse
from collections import Counter
from contextlib import redirect_stdout
from pathlib import Path
import os
import re
import sys
import tempfile

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from syzgen.config import Options
from syzgen.parser.generate import TemplateGenerator
from syzgen.parser.models import BaseModel
from syzgen.parser.syscalls import Syscall
from syzgen.parser.syscalls.ioctl import IOCTLMethod, IOCTLOpen
from syzgen.parser.syscalls.mmap import Mmap
from syzgen.parser.syscalls.read import SysRead
from syzgen.parser.syscalls.write import SysWrite
from syzgen.parser.types import KnownType


OPERATIONS = {"open", "release", "read", "write", "mmap", "unlocked_ioctl"}
ALIASES = {"close": "release", "ioctl": "unlocked_ioctl"}


class DeviceClose(Syscall):
    NAME = "close"
    ARG_FD = "fd"

    def __init__(self, name, fd):
        super().__init__(name)
        self.args.append(fd)
        self.validate()


def callback(value):
    op, separator, symbol = value.partition("=")
    op = ALIASES.get(op, op)
    if not separator or not symbol or op not in OPERATIONS:
        raise argparse.ArgumentTypeError("expected OP=SYMBOL, with OP one of open, close/release, read, write, mmap, ioctl/unlocked_ioctl")
    return op, symbol


def declared_ioctl(value):
    number, separator, typ = value.partition(":")
    try:
        cmd = int(number, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected a decimal or hexadecimal ioctl number") from exc
    if not 0 <= cmd <= 0xffffffff:
        raise argparse.ArgumentTypeError("ioctl number must fit in an unsigned 32-bit integer")
    if not separator:
        typ = "intptr"
    if not re.fullmatch(r"intptr|const\[0\]|ptr\[(in|out|inout),\s*(int(8|16|32|64)|array\[int8\])\]", typ):
        raise argparse.ArgumentTypeError("expected intptr, const[0], or ptr[direction, integer or array[int8]]")
    return cmd, typ


def verify_module(path, callbacks, kernel):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        machine = elf["e_machine"]
        if elf["e_type"] != "ET_REL" or elf.elfclass != 64 or not elf.little_endian:
            raise ValueError(f"{path}: expected a little-endian 64-bit ELF kernel module")
        table = elf.get_section_by_name(".symtab")
        if table is None:
            raise ValueError(f"{path}: missing ELF symbol table")
        functions = Counter(sym.name for sym in table.iter_symbols()
                            if sym["st_info"]["type"] == "STT_FUNC"
                            and isinstance(sym["st_shndx"], int))
        for op, name in callbacks.items():
            if functions[name] != 1:
                raise ValueError(f"{op}={name}: expected one defined function in {path}, found {functions[name]}")
    if kernel:
        with kernel.open("rb") as stream:
            image = ELFFile(stream)
            if (image["e_type"] not in {"ET_EXEC", "ET_DYN"} or image["e_machine"] != machine
                    or image.elfclass != 64 or not image.little_endian):
                raise ValueError(f"{kernel}: expected a vmlinux ELF matching the module architecture")


def render(name, path, callbacks, commands):
    model = BaseModel(name)
    opener = IOCTLOpen(name, path)
    model.add_syscall(opener)
    model.add_syscall(DeviceClose(name, opener.ret.copy()))
    for op, cls in (("read", SysRead), ("write", SysWrite), ("mmap", Mmap)):
        if op in callbacks:
            model.add_syscall(cls(name))
    if "unlocked_ioctl" in callbacks:
        if not commands:
            model.add_syscall(IOCTLMethod(name, fd=opener.ret.copy()))
        for cmd, typ in sorted(commands.items()):
            arg = KnownType({"name": typ, "size": 8}, typename="arg")
            model.add_syscall(IOCTLMethod(f"{name}_Group{cmd:x}_0", fd=opener.ret.copy(), cmd=cmd, arg=arg))
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / "device.txt"
        TemplateGenerator(model).run(str(output), finalize=True)
        return output.read_text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", type=Path)
    parser.add_argument("--kernel", type=Path, help="check the architecture of this vmlinux")
    parser.add_argument("--device", required=True, help="absolute path of the device node")
    parser.add_argument("--symbol", action="append", required=True, type=callback, metavar="OP=SYMBOL",
                        help="repeat for open, close/release, read, write, mmap or ioctl/unlocked_ioctl")
    parser.add_argument("--ioctl", action="append", default=[], type=declared_ioctl, metavar="NUMBER[:TYPE]",
                        help="repeat for each documented ioctl, e.g. '0x636f:ptr[in, int32]'")
    parser.add_argument("--name", help="Syzlang identifier (default: module basename)")
    parser.add_argument("-o", "--output", type=Path, help="output file (default: stdout)")
    args = parser.parse_args()
    name = args.name if args.name is not None else args.module.stem.replace("-", "_")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        parser.error("specify a valid Syzlang identifier with --name")
    if not os.path.isabs(args.device) or not args.device.isprintable() or any(c in args.device for c in '"\\'):
        parser.error("--device must be an absolute path representable in a Syzlang string")
    callbacks = dict(args.symbol)
    commands = dict(args.ioctl)
    if len(callbacks) != len(args.symbol) or len(commands) != len(args.ioctl):
        parser.error("duplicate callback or ioctl command number")
    if commands and "unlocked_ioctl" not in callbacks:
        parser.error("--ioctl requires an ioctl callback")
    try:
        verify_module(args.module, callbacks, args.kernel)
        with redirect_stdout(sys.stderr):
            Options().set_options(None)
        description = render(name, args.device, callbacks, commands)
        if args.output is None:
            sys.stdout.write(description)
        else:
            if args.output.exists() and any(args.output.samefile(p) for p in (args.module, args.kernel) if p):
                parser.error("output would overwrite an input file")
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.output.parent,
                                             delete_on_close=False) as out:
                out.write(description)
                out.close()
                os.replace(out.name, args.output)
    except (ValueError, OSError, ELFError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")


if __name__ == "__main__":
    main()
