import logging
import os
from pathlib import Path
import sys
from ko2syzlang import DeviceClose
from syzgen.parser.syscalls.ioctl import IOCTLOpen
import angr
from syzgen.config import Options
from syzgen.analysis.command import LinuxCommandExtractor
from syzgen.parser.models.ioctl import LinuxDriverModel
from syzgen.parser.generate import TemplateGenerator
from syzgen.target import Target
from syzgen.analysis.ioctl import LinuxInterfaceRecovery

logging.getLogger("syzgen").setLevel(logging.DEBUG)
logging.getLogger("syzgen").addHandler(logging.FileHandler(Path(__file__).with_name("analysis.log"), mode="w"))
from syzgen.executor import BaseExecutor
original_post = BaseExecutor.post_execute
def record_stashes(self, simgr):
    print("stashes", {name: len(states) for name, states in simgr.stashes.items()}, flush=True)
    for err in simgr.errored:
        print("errored", hex(err.state.addr), repr(err.error), flush=True)
    return original_post(self, simgr)
BaseExecutor.post_execute = record_stashes
root = Path(sys.argv[1]).resolve()
os.chdir(Path(__file__).parent)
kernel = root / "linux"
module = str(kernel / "drivers/syzgen_hook/hook.ko")
binary = str(kernel / "vmlinux")
options = Options()
options.config = dict(target="linux", type="dummy", kernel=str(kernel), binary=str(kernel), project_name="hook")
options.set_options(None)
options.timeout = 120
target = Target.Create()
p = angr.Project(binary, force_load_libs=[module])
module_obj = next(obj for obj in p.loader.all_objects if obj.binary and Path(obj.binary).resolve() == Path(module))
ops = {}
for op, name in (("open", "hook_open"), ("release", "hook_release"),
                 ("mmap", "hook_mmap"), ("unlocked_ioctl", "hook_ioctl")):
    symbol = module_obj.get_symbol(name)
    if symbol is None:
        raise RuntimeError(f"{module}: missing callback {name}")
    ops[op] = symbol.rebased_addr
del p, module_obj, symbol
model = LinuxDriverModel("hook")
device_path = "/sys/kernel/debug/hook"
model.initialize(ops, dev_path=device_path)
LinuxCommandExtractor(target, model, False, binary, libs=[module]).run()
for _, interface in model._syscall_models():
 print("discovered", sorted(interface.dispatcher.methods), flush=True)
recovery = LinuxInterfaceRecovery(
    target,
    binary,         # vmlinux
    -1,             # ioctl numbers
    model,          
    False,          
    libs=[module],  # hook.ko
)
recovery.run()
output_model = recovery.model.copy()
output_model.add_syscall(DeviceClose("hook", IOCTLOpen("hook", device_path).ret.copy()))
TemplateGenerator(output_model).run("hook_gen.txt", True)
