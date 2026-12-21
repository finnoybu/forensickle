# macOS virtual machines for the probe, without a window

The Intel Mac that hosts these runs macOS 12, which Apple left behind,
so the VMs are built and driven entirely from the command line: VMware
Fusion's engine (`vmrun`, `vmware-vmx`) runs there even though the Fusion
window will not, and the VM's console is reached over VNC.

## What is on the host

| Thing | Where | From |
|---|---|---|
| VMware Fusion 13.6.4 | `/Applications/VMware Fusion.app` | Broadcom's support portal (an account is needed; no public mirror) |
| Apple's full installers | `~/VMs/installers/InstallAssistant-<version>.pkg` | Apple's software update catalog, direct links, no account |
| `vncdotool` | `~/Library/Python/3.9/bin/vncdo` | `pip install --user vncdotool` (with `cryptography<42` on Python 3.9) |

Fusion 13.6.4 and 26H2 both declare macOS 13 as their minimum. The window
of either refuses to open on 12, but 13.6.4's engine runs; 26H2's was not
tried further. The Fusion window is never needed: `vmrun` powers VMs on
and off, takes snapshots, and the engine runs unlicensed under `vmrun`.

## The scripts

| Script | Does |
|---|---|
| `make-installer.sh <pkg>` | installs the package with Apple's `installer`, moves the resulting `Install macOS <Name>.app` to `~/VMs/apps/`, and writes a bootable `~/VMs/iso/<Name>-<version>.iso` from it with `createinstallmedia` |
| `new-vm.sh <name> <guest> <iso>` | makes `~/VMs/<name>/` with a flat sparse disk, the install image as a second disk, EFI, NAT networking, VNC on 127.0.0.1 |
| `vm.sh <name> <action>` | start, stop, status, console screenshot, keys, clicks, the guest's address, SSH into it, snapshots |
| `provision.sh <name> account` | with the VM off: a `probe` administrator with the host's key, SSH on, sudo without a password, Setup Assistant marked done, written straight onto the VM's data volume |
| `provision.sh <name> fda` | with the VM off, after its first boot: Full Disk Access for SSH sessions, as a row in the system's privacy database |

## Building one

```
probe/vm/make-installer.sh ~/VMs/installers/InstallAssistant-13.7.8.pkg
probe/vm/new-vm.sh macos13 darwin22-64 ~/VMs/iso/Ventura-13.7.8.iso
probe/vm/vm.sh macos13 start
probe/vm/vm.sh macos13 shot          # look at the console; drive the installer with key/click
```

The installer itself is the one part done by hand over VNC: language,
Install macOS, the licence, the disk. It takes most of an hour and
restarts the VM twice. Once the installed system reaches Setup Assistant,
power the VM off, provision the account, boot, confirm `vm.sh macos13 ssh
uname -a`, power off, provision Full Disk Access, boot, and take the
baseline snapshot:

```
probe/vm/vm.sh macos13 kill
probe/vm/provision.sh macos13 account
probe/vm/vm.sh macos13 start && sleep 90 && probe/vm/vm.sh macos13 ssh sw_vers
probe/vm/vm.sh macos13 stop
probe/vm/provision.sh macos13 fda
probe/vm/vm.sh macos13 start
probe/vm/vm.sh macos13 snapshot baseline
```

Then the probe runs against it like any other Mac, with an SSH alias for
`probe@<address>` and the key `~/.ssh/probe_ed25519`:

```
probe/run.sh macos13 13-intel
```

## Things learned the hard way

- A hand-written `.vmx` must carry the PCIe bridge entries and slot numbers
  Fusion generates (`pciBridge0`, `pciBridge4` to `7`, their
  `pciSlotNumber`s, `ethernet0.pciSlotNumber`), or `vmware-vmx` dies with a
  segmentation fault right after "No PCIe slot available for Ethernet0".
- The Metal renderer needs macOS 13 and falls back to the basic one on 12;
  that is fine for a console over VNC.
- `InstallAssistant.pkg` must be installed with Apple's `installer`, not
  taken apart with `pkgutil --expand-full`. Its payload holds a 40 MB
  application shell, and the package file itself doubles as the 12 GB
  `SharedSupport.dmg`: Apple's postinstall links the whole package in under
  `Contents/SharedSupport/`. An application built from the smaller image
  inside the package makes media that `createinstallmedia` accepts and the
  macOS installer then rejects as "damaged".
- `codesign -v` says "resource envelope is obsolete (custom omit rules)" of
  every Install macOS application, the genuine ones included. It means
  nothing here.
- The VM's EFI does not boot the install image as a CD. Attached as a
  second hard disk (a flat descriptor over the raw image) it boots, and the
  Boot Manager falls through to it when the first disk is empty.
- `startosinstall` refuses to run from the recovery Terminal ("installer is
  damaged" there too, misleadingly); the graphical installer is the way.
- Over VNC, Command is `super` (so `super-q`), and capitals and shifted
  symbols must be sent as shift plus the plain key: `vm.sh type` does that.
- A VM's disk is a flat raw file so the host can `hdiutil attach` it while
  the VM is off. `mkfile -n` makes it sparse; it grows as the guest writes.
- Guest identifiers: `darwin22-64` for 13, `darwin23-64` for 14,
  `darwin24-64` for 15. Later versions run under the newest one Fusion
  13.6 knows.
- VMs have no Secure Enclave, and iCloud sign-in in a VM needs macOS 15 or
  later on both host and guest, so neither is available on this host.
