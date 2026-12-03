Description: Forensickle comparison - environment variables
Author: Forensickle
Version: 1
Id: 9a4c1e37-5b28-4d6f-8e19-3c7a0b5d2f46
Keys:
    -
        Description: Environment variables
        HiveType: SYSTEM
        Category: System info
        KeyPath: ControlSet001\Control\Session Manager\Environment
        Recursive: false
        Comment: ""
    -
        Description: Environment variables
        HiveType: SYSTEM
        Category: System info
        KeyPath: ControlSet002\Control\Session Manager\Environment
        Recursive: false
        Comment: ""
    -
        Description: Environment variables
        HiveType: SYSTEM
        Category: System info
        KeyPath: ControlSet003\Control\Session Manager\Environment
        Recursive: false
        Comment: ""
    -
        Description: Environment variables
        HiveType: NTUSER
        Category: System info
        KeyPath: Environment
        Recursive: false
        Comment: ""
    -
        Description: Environment variables
        HiveType: NTUSER
        Category: System info
        KeyPath: Volatile Environment
        Recursive: true
        Comment: ""
