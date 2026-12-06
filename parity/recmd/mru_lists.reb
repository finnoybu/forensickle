Description: Forensickle comparison - recently used lists
Author: Forensickle
Version: 1
Id: 3dbec643-4b55-4b84-a859-60f0d8a46e4d
Keys:
    -
        Description: Recently used
        HiveType: NTUSER
        Category: User activity
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
        Recursive: false
        Comment: ""
    -
        Description: Recently used
        HiveType: NTUSER
        Category: User activity
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs
        Recursive: true
        Comment: ""
    -
        Description: Recently used
        HiveType: NTUSER
        Category: User activity
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU
        Recursive: true
        Comment: ""
    -
        Description: Recently used
        HiveType: NTUSER
        Category: User activity
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU
        Recursive: false
        Comment: ""
    -
        Description: Recently used
        HiveType: NTUSER
        Category: User activity
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\CIDSizeMRU
        Recursive: false
        Comment: ""
    -
        Description: Recently used
        HiveType: NTUSER
        Category: User activity
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\FirstFolder
        Recursive: false
        Comment: ""
