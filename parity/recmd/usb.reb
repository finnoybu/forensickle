Description: Forensickle comparison - USB devices and mounted devices
Author: Forensickle
Version: 1
Id: 6f1d2c4e-93a7-4b58-8e0f-3c5a7d9b1e42
Keys:
    -
        Description: USBSTOR
        HiveType: SYSTEM
        Category: Devices
        KeyPath: ControlSet*\Enum\USBSTOR
        Recursive: false
        Comment: USB storage devices
    -
        Description: USB
        HiveType: SYSTEM
        Category: Devices
        KeyPath: ControlSet*\Enum\USB
        Recursive: false
        Comment: USB devices of every kind
    -
        Description: MountedDevices
        HiveType: SYSTEM
        Category: Devices
        KeyPath: MountedDevices
        Recursive: false
        Comment: Volumes and the drive letters they were given
