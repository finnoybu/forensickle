#!/bin/bash
# Makes a macOS virtual machine for VMware Fusion without Fusion's window:
# a folder under ~/VMs/<name>/ with an empty flat sparse disk, the install
# image attached as a second disk, and a configuration that boots EFI, reaches the
# network through NAT, and serves its console over VNC on 127.0.0.1 so
# probe/vm/vm.sh can see and drive it.
#
#   probe/vm/new-vm.sh <name> <guest> <install image> [disk GB] [memory MB] [vcpus]
#   probe/vm/new-vm.sh macos13 darwin22-64 ~/VMs/iso/Ventura-13.7.8.iso
#
# Guest identifiers Fusion knows: darwin22-64 (macOS 13), darwin23-64 (14),
# darwin24-64 (15); later versions run as the newest it knows.
# The VNC port is 5900 + the VM's index in ~/VMs/ports, kept there so it
# never changes for a VM.
set -euo pipefail
name=${1:?name}
guest=${2:?guest identifier, e.g. darwin22-64}
iso=${3:?install image}
disk=${4:-80}
memory=${5:-4096}
vcpus=${6:-1}
fusion="/Applications/VMware Fusion.app/Contents/Library"
dir=~/VMs/$name
[[ -e $dir ]] && { echo "new-vm: $dir exists" >&2; exit 1; }
[[ -s $iso ]] || { echo "new-vm: no install image at $iso" >&2; exit 1; }

# The install image goes in as a second hard disk, through a flat
# descriptor over the raw image: the VM's EFI will not boot it as a CD.
installer_vmdk="${iso%.iso}-installer.vmdk"
if [[ ! -s $installer_vmdk ]]; then
    iso_sectors=$(( $(stat -f %z "$iso") / 512 ))
    cat >"$installer_vmdk" <<DESCRIPTOR
# Disk DescriptorFile
version=1
encoding="UTF-8"
CID=fffffffe
parentCID=ffffffff
createType="monolithicFlat"

# Extent description
RW $iso_sectors FLAT "$(basename "$iso")" 0

# The Disk Data Base
#DDB
ddb.adapterType = "lsilogic"
ddb.geometry.cylinders = "$(( iso_sectors / 255 / 63 ))"
ddb.geometry.heads = "255"
ddb.geometry.sectors = "63"
ddb.longContentID = "$(uuidgen | tr -d - | tr 'A-F' 'a-f')"
ddb.virtualHWVersion = "20"
DESCRIPTOR
fi

ports=~/VMs/ports
touch "$ports"
if ! grep -q "^$name	" "$ports"; then
    next=$(( $(wc -l <"$ports") + 1 ))
    printf '%s\t%s\n' "$name" "$((5900 + next))" >>"$ports"
fi
port=$(awk -F'\t' -v n="$name" '$1==n{print $2}' "$ports")

mkdir -p "$dir"
cd "$dir"
# A flat disk: a descriptor and one raw file, left sparse (mkfile -n), so
# the host can attach the raw file with hdiutil while the VM is off and
# reach the installed system's volumes.
sectors=$(( disk * 1024 * 1024 * 1024 / 512 ))
mkfile -n "${disk}g" "$name-flat.vmdk"
cat >"$name.vmdk" <<DESCRIPTOR
# Disk DescriptorFile
version=1
encoding="UTF-8"
CID=fffffffe
parentCID=ffffffff
createType="monolithicFlat"

# Extent description
RW $sectors FLAT "$name-flat.vmdk" 0

# The Disk Data Base
#DDB
ddb.adapterType = "lsilogic"
ddb.geometry.cylinders = "$(( sectors / 255 / 63 ))"
ddb.geometry.heads = "255"
ddb.geometry.sectors = "63"
ddb.longContentID = "$(uuidgen | tr -d - | tr 'A-F' 'a-f')"
ddb.virtualHWVersion = "20"
DESCRIPTOR
cat >"$name.vmx" <<EOF
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "20"
virtualHW.productCompatibility = "hosted"
displayName = "$name"
guestOS = "$guest"
firmware = "efi"
nvram = "$name.nvram"
memsize = "$memory"
numvcpus = "$vcpus"
cpuid.coresPerSocket = "$vcpus"
powerType.powerOff = "soft"
powerType.powerOn = "soft"
powerType.suspend = "soft"
powerType.reset = "soft"
tools.syncTime = "TRUE"
mainMem.useNamedFile = "FALSE"
MemTrimRate = "0"
sched.mem.pshare.enable = "FALSE"
prefvmx.minVmMemPct = "100"
sched.mem.pin = "TRUE"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
pciBridge5.present = "TRUE"
pciBridge5.virtualDev = "pcieRootPort"
pciBridge5.functions = "8"
pciBridge6.present = "TRUE"
pciBridge6.virtualDev = "pcieRootPort"
pciBridge6.functions = "8"
pciBridge7.present = "TRUE"
pciBridge7.virtualDev = "pcieRootPort"
pciBridge7.functions = "8"
pciBridge0.pciSlotNumber = "17"
pciBridge4.pciSlotNumber = "21"
pciBridge5.pciSlotNumber = "22"
pciBridge6.pciSlotNumber = "23"
pciBridge7.pciSlotNumber = "24"
vmci0.present = "TRUE"
vmci0.pciSlotNumber = "35"
hpet0.present = "TRUE"
floppy0.present = "FALSE"
sata0.present = "TRUE"
sata0.pciSlotNumber = "36"
sata0:0.present = "TRUE"
sata0:0.fileName = "$name.vmdk"
sata0:1.present = "TRUE"
sata0:1.fileName = "$installer_vmdk"
ethernet0.present = "TRUE"
ethernet0.connectionType = "nat"
ethernet0.addressType = "generated"
ethernet0.virtualDev = "e1000e"
ethernet0.linkStatePropagation.enable = "TRUE"
ethernet0.pciSlotNumber = "160"
usb.present = "TRUE"
usb.pciSlotNumber = "32"
ehci.present = "TRUE"
ehci.pciSlotNumber = "34"
usb_xhci.present = "TRUE"
usb_xhci.pciSlotNumber = "192"
usb.vbluetooth.startConnected = "FALSE"
mouse.vusb.enable = "TRUE"
mouse.vusb.useBasicMouse = "FALSE"
sound.present = "FALSE"
svga.autodetect = "FALSE"
svga.vramSize = "134217728"
svga.graphicsMemoryKB = "262144"
mks.enable3d = "FALSE"
RemoteDisplay.vnc.enabled = "TRUE"
RemoteDisplay.vnc.ip = "127.0.0.1"
RemoteDisplay.vnc.port = "$port"
msg.autoAnswer = "TRUE"
answer.msg.uuid.altered = "I copied it"
smc.present = "TRUE"
ich7m.present = "TRUE"
board-id.reflectHost = "TRUE"
hw.model.reflectHost = "TRUE"
serialNumber.reflectHost = "TRUE"
smbios.reflectHost = "TRUE"
EOF
echo "new-vm: $dir/$name.vmx, VNC 127.0.0.1:$port" >&2
echo "$dir/$name.vmx"
