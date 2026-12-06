Description: Forensickle comparison - logging settings
Author: Forensickle
Version: 1
Id: 0d92681a-e9b4-520e-9509-6e3d609f1974
Keys:
    -
        Description: logging settings
        HiveType: SOFTWARE
        Category: Forensickle
        KeyPath: Microsoft\Windows\CurrentVersion\WINEVT\Channels
        ValueName: Enabled
        Recursive: true
        Comment: ""
    -
        Description: logging settings
        HiveType: SYSTEM
        Category: Forensickle
        KeyPath: ControlSet001\Control\WMI\Autologger
        ValueName: Enabled
        Recursive: true
        Comment: ""
    -
        Description: logging settings
        HiveType: SYSTEM
        Category: Forensickle
        KeyPath: ControlSet002\Control\WMI\Autologger
        ValueName: Enabled
        Recursive: true
        Comment: ""
    -
        Description: logging settings
        HiveType: SYSTEM
        Category: Forensickle
        KeyPath: ControlSet003\Control\WMI\Autologger
        ValueName: Enabled
        Recursive: true
        Comment: ""
