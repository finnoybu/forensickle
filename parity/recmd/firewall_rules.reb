Description: Forensickle comparison - Firewall rules
Author: Forensickle
Version: 1
Id: 683a1b12-d28f-47ce-bc39-6593de3cbdac
Keys:
    -
        Description: Firewall rules
        HiveType: SYSTEM
        Category: Network
        KeyPath: ControlSet00*\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules
        Recursive: false
        Comment: ""
    -
        Description: Firewall rules
        HiveType: SYSTEM
        Category: Network
        KeyPath: ControlSet00*\Services\SharedAccess\Parameters\FirewallPolicy\RestrictedServices\AppIso\FirewallRules
        Recursive: false
        Comment: ""
    -
        Description: Firewall rules
        HiveType: SYSTEM
        Category: Network
        KeyPath: ControlSet00*\Services\SharedAccess\Parameters\FirewallPolicy\Mdm\FirewallRules
        Recursive: false
        Comment: ""
