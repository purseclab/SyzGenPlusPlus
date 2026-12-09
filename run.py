import logging
import os
from pathlib import Path
import sys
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
root = Path(sys.argv[1])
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
s = p.loader.find_symbol("hook_ioctl")
assert s and s.owner.binary == module
entry = s.rebased_addr
print("entry",hex(entry), flush=True)
del p, s
model = LinuxDriverModel("hook")
model.initialize({"unlocked_ioctl": entry}, dev_path="/sys/kernel/debug/hook")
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
TemplateGenerator(recovery.model.copy()).run("hook_gen.txt", True)
#TemplateGenerator(model.copy()).run("hook_gen.txt", True)
