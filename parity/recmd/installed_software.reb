Description: Forensickle comparison - Installed software
Author: Forensickle
Version: 1
Id: 5d2a9c7e-6b31-4f80-8e14-a9c3f7d1b624
Keys:
    -
        Description: Installed software
        HiveType: SOFTWARE
        Category: Installed Software
        KeyPath: Microsoft\Windows\CurrentVersion\Uninstall
        Recursive: false
        Comment: Programs registered for every user
    -
        Description: Installed software (32-bit)
        HiveType: SOFTWARE
        Category: Installed Software
        KeyPath: WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall
        Recursive: false
        Comment: 32-bit programs registered for every user
    -
        Description: Installed software (user)
        HiveType: NTUSER
        Category: Installed Software
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Uninstall
        Recursive: false
        Comment: Programs registered for one user
