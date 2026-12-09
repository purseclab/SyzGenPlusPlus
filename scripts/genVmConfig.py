"""Generate the VMware guest config used by genConfig.sh."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from syzgen.config import load_project_config


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--syzkaller", metavar="PATH", help="path to your Syzkaller checkout")
    args = parser.parse_args()
    try:
        config = load_project_config("config", args.syzkaller)
    except ValueError as exc:
        parser.error(str(exc))

    guests = subprocess.check_output(["vmrun", "list"], text=True).splitlines()[1:]
    if not guests:
        sys.exit("start the VM first")
    config["vmpath"] = guests[0]
    config["ip"] = subprocess.check_output(
        ["vmrun", "getGuestIPAddress", guests[0], "-wait"], text=True
    ).strip()
    config.setdefault("kernel", "to/be/filled")
    config.setdefault("user", "wchen130")
    for key in ("dead", "waypoint", "funcWithZero", "funcWithOne"):
        config.setdefault(key, {})
    config.setdefault("entitlements", [
        "com.apple.private.iowatchdog.user-access",
        "com.apple.private.applehda.user-access",
        "com.apple.private.audio.driver-host",
        "com.apple.hid.system.user-access-service",
        "com.apple.hid.system.server-access",
        "com.apple.iokit.CoreAnalytics.user",
        "com.apple.private.applegraphicsdevicecontrol",
        "com.apple.private.gpuwrangler",
        "com.apple.private.KextAudit.user-access",
        "com.apple.private.security.AppleImage4.user-client",
        "com.apple.private.applecredentialmanager.allow",
        "com.apple.private.diskimages.kext.user-client-access",
        "com.apple.private.applesse.allow",
        "com.apple.private.timesync.clock-testing",
        "com.apple.hid.system.user-access-fast-path",
        "com.apple.private.applesmc.user-access",
        "com.apple.private.timesync.edge-generate",
        "com.apple.private.timesync.edge-capture",
        "com.apple.hid.manager.user-access-protected",
        "com.apple.private.applefdekeystore.readpassphrase",
        "com.apple.private.securityd.stash",
        "com.apple.private.securityd.keychain",
        "com.apple.private.applefdekeystore.deletepassphrase",
        "com.apple.private.storage.revoke-access",
        "com.apple.keystore.filevault",
        "com.apple.bluetooth.iokit-user-access",
        "com.apple.vm.device-access"
    ])
    with open("config", "w") as fp:
        json.dump(config, fp, indent=2)
        fp.write("\n")
    print("Check the SSH user and kernel path in config.")


if __name__ == "__main__":
    main()
