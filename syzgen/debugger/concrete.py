import logging

from angr_targets.concrete import ConcreteTarget
from angr.errors import SimConcreteMemoryError, SimConcreteRegisterError

from syzgen.debugger.proxy import Proxy
from syzgen.models import isAllocObject

logger = logging.getLogger(__name__)


class DebuggerConcreteTarget(ConcreteTarget):
    def __init__(self, proxy):
        super().__init__()
        self.proxy: Proxy = proxy

    def read_register(self, register, **kwargs):
        try:
            val = self.proxy.read_register(register)
            if isinstance(val, str):
                if val.startswith("0x"):
                    return int(val, 16)
                return int(val)
            else:
                return val
        except:
            logger.debug("failed to register %s", register)
            raise SimConcreteRegisterError("reg: %s" % register)

    def read_memory(self, address, nbytes, **kwargs):
        try:
            logger.debug("read %d from %#x", nbytes, address)
            if isAllocObject(address):  # special region for allocation
                return b'\x00'*nbytes
            res = self.proxy.read_memory(address, nbytes, **kwargs)
            if res is None:
                logger.error("failed to read %#x", address)
                return b'\x00'*nbytes
            return res
        except:
            raise SimConcreteMemoryError(
                "read mem addr: %x %d" % (address, nbytes))

    def exit(self):
        # self.sock.close()
        pass
