"""Build prioritized decompile target list from func_names.json.
Priorities: remote/reachable attack surface in top-ranked kexts."""
import json, re

names = json.load(open("func_names.json"))

# kext priority and in-kext keyword filters
RULES = {
    "com.apple.driver.AppleAVE2":
        r"parse|decode|bitstream|slice|header|nal|sps|pps|vps|coeff|mb_|cabac|cavlc|Process|Init|Configure|UserClient|external",
    "com.apple.iokit.IOUSBHostFamily":
        r"Descriptor|Parse|Control|Transfer|UserClient|external|Submit|Complete",
    "com.apple.iokit.IOSkywalkFamily":
        r"channel|flow|packet|UserClient|external|Ring|Submit|Copy",
    "com.apple.AGXG18P":
        r"UserClient|external|Submit|Command|Buffer|Map|Surface",
    "com.apple.driver.AppleBasebandPCI":
        r"UserClient|external|Transfer|Ring|Packet|Descriptor",
    "com.apple.iokit.IOSurface":
        r"UserClient|external|Surface|Create|Lock|Map",
    "com.apple.security.sandbox":
        r"check|eval|filter|profile|parse|compile",
    "com.apple.driver.AppleMobileFileIntegrity":
        r"verify|validate|check|signature|trust|UserClient",
    "com.apple.kernel":
        r"necp_|copyin|copyout|vm_map|kqueue|kevent|filt_|ioctl|socket|mbuf|skywalk|ntstat",
}
# generic: any kext, user-reachable dispatch
GENERIC = r"externalMethod|ExternalMethod|getTargetAndMethod|UserClient.*(Dispatch|Method)|ioctl"

targets = {}  # addr -> {kext, name}
for addr, info in names.items():
    kext = info["kext"]
    for nm in info["names"]:
        matched = False
        if kext in RULES and re.search(RULES[kext], nm, re.IGNORECASE):
            matched = True
        if re.search(GENERIC, nm):
            matched = True
        if matched:
            targets[addr] = {"kext": kext, "name": nm}
            break

from collections import Counter
c = Counter(v["kext"] for v in targets.values())
print(f"targets: {len(targets)}")
for k, n in c.most_common(20):
    print(f"  {k}: {n}")
json.dump(targets, open("decomp_targets.json", "w"), indent=1)
print("saved decomp_targets.json")
