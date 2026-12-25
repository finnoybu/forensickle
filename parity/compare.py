#!/usr/bin/env python3
"""Compare one Forensickle artifact with a reference tool's output.

    python parity/compare.py --artifact process_list --reference velociraptor \\
        --ours var/demo/run/packages/forensickle_HOST_....zip --theirs pslist.jsonl

Measures the three things docs/PARITY.md asks for: field coverage, record
match, and value match. The mapping between a reference tool's fields and
Forensickle's lives in parity/mappings/<artifact>.json.

Both collections must come from the same machine, elevated, as close together
in time as possible. Exit status is 0 at parity, 1 below it, 2 on bad input.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

MAPPINGS = Path(__file__).resolve().parent / "mappings"

_ISO = re.compile(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:?\d\d)?$")


def epoch_ms(value) -> int:
    """UTC epoch milliseconds from a number that already is one, or from an
    ISO-8601 timestamp of any fractional precision."""
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    match = _ISO.match(text)
    if not match:
        return int(float(text))
    date, clock, fraction, zone = match.groups()
    zone = "+00:00" if zone in (None, "Z") else zone
    if ":" not in zone:
        zone = zone[:3] + ":" + zone[3:]
    moment = datetime.fromisoformat(f"{date}T{clock}{zone}").astimezone(timezone.utc)
    millis = int((fraction or "0")[:3].ljust(3, "0"))
    return int(moment.timestamp()) * 1000 + millis


def wmi_time(value) -> int:
    """UTC epoch milliseconds from `20240301010000.500000+060`, or from a
    time written any other way."""
    text = str(value).strip()
    match = re.fullmatch(r"(\d{14})\.(\d{3})\d*([+-]\d+)?", text)
    if not match:
        return epoch_ms(value)
    moment = datetime.strptime(match.group(1), "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    ahead = int(match.group(3) or 0)
    return int(moment.timestamp()) * 1000 + int(match.group(2)) - ahead * 60_000


_US_DATE = re.compile(r"^(\d\d)-(\d\d)-(\d{4})$")


def date_ms(value) -> int | None:
    """UTC epoch milliseconds for a timestamp, or for midnight on a date
    written month-day-year. The year 1 is how some tools write "no date"."""
    text = str(value).strip()
    if text.startswith("0001-"):
        return None
    match = _US_DATE.match(text)
    if match:
        month, day, year = (int(part) for part in match.groups())
        return int(datetime(year, month, day, tzinfo=timezone.utc).timestamp()) * 1000
    return epoch_ms(value)


_OID_ATTRIBUTE = re.compile(r'(?:OID\.|UnknownOID=)([0-9.]+)(?:=(?:"[^"]*"|[^,]*))?')


def x500_name(value) -> str:
    """A certificate name reduced to what every tool agrees on.

    Tools render the same name differently: Windows writes `S=` and quotes
    values that contain commas; Velociraptor writes `ST=`, never quotes, and
    for attributes it has no name for prints the identifier without its value.
    This keeps the attributes, their order and every value both sides give,
    and for attributes known only by identifier compares the identifier.
    """
    text = _OID_ATTRIBUTE.sub(lambda m: f"OID={m.group(1)}", str(value).strip())
    text = text.replace('"', "")
    text = re.sub(r"(^|, )S=", r"\1ST=", text)
    text = re.sub(r"(^|, )(?:SERIALNUMBER|SN)=", r"\1SERIALNUMBER=", text)
    return text


_SERVICE_TYPES = {"kerneldriver": 1, "filesystemdriver": 2, "adapter": 4, "recognizerdriver": 8,
                  "win32ownprocess": 16, "win32shareprocess": 32, "interactiveprocess": 256}


def mounted_data(value) -> str:
    """The bytes of a MountedDevices value as hex, from hex or from the way
    RECmd writes them: a device's name as text, or a partition identifier
    as "Partition: GPT DMIO:ID: 27-5E-..."."""
    text = str(value).strip()
    if re.fullmatch(r"(?:[0-9a-f]{2})+", text):
        return text
    match = re.fullmatch(r"Partition: GPT DMIO:ID: ((?:[0-9A-Fa-f]{2}-?)+)", text)
    if match:
        return b"DMIO:ID:".hex() + match.group(1).replace("-", "").lower()
    return text.encode("utf-16-le").hex()


_KNOWN_FOLDERS = {
    "{programfilesx64}": "{6d809377-6af0-444b-8957-a3773f02200e}",
    "{programfilesx86}": "{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}",
    "{system}": "{1ac14e77-02e7-4e5d-b744-2eb1ae5198b7}",
    "{systemx86}": "{d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27}",
    "{windows}": "{f38bf404-1d43-42f2-9305-67de0b28fc23}",
    "{common programs}": "{0139d44e-6afe-49f2-8690-3dafcae6ffb8}",
    "{programs}": "{a77f5d77-2e2b-44c3-a6a2-aba601054a51}",
    "{user pinned}": "{9e3995ab-1f9c-4f13-b827-48b24b6c7174}",
}


def known_folder_name(value) -> str:
    text = re.sub(r"\{unmapped guid: ([0-9a-f-]+)\}", r"{\1}", str(value).strip().casefold())
    for name, identifier in _KNOWN_FOLDERS.items():
        text = text.replace(name, identifier)
    return text


def duration_seconds(value):
    text = str(value).strip()
    match = re.fullmatch(r"(\d+)d, (\d+)h, (\d+)m, (\d+)s", text)
    if match:
        days, hours, minutes, seconds = (int(part) for part in match.groups())
        return ((days * 24 + hours) * 60 + minutes) * 60 + seconds or None
    return int(float(text)) // 1000 or None


def service_type(value):
    """A service's type as a number, from the number or from RECmd's names."""
    text = str(value).strip().casefold()
    try:
        number = int(float(text))
    except ValueError:
        number = sum(_SERVICE_TYPES[name.strip()] for name in text.split(","))
    return None if number == 4 else number


# How two values for the same fact are judged equal.
SI_FLAGS = {
    "none": 0, "readonly": 0x1, "hidden": 0x2, "system": 0x4, "volumelabel": 0x8, "directory": 0x10,
    "archive": 0x20, "device": 0x40, "normal": 0x80, "temporary": 0x100, "sparsefile": 0x200,
    "reparsepoint": 0x400, "compressed": 0x800, "offline": 0x1000, "notcontentindexed": 0x2000,
    "encrypted": 0x4000, "integritystream": 0x8000, "virtual": 0x10000, "noscrubdata": 0x20000,
    "recallonopen": 0x40000, "recallondataaccess": 0x400000, "pinned": 0x80000, "unpinned": 0x100000,
    "isdirectory": 0x10000000, "isindexview": 0x20000000,
    # What MFTECmd calls bit 0x40000 in a change journal record.
    "hasea": 0x40000,
}

USN_REASONS = {
    "dataoverwrite": 0x1, "dataextend": 0x2, "datatruncation": 0x4, "nameddataoverwrite": 0x10,
    "nameddataextend": 0x20, "nameddatatruncation": 0x40, "filecreate": 0x100, "filedelete": 0x200,
    "eachange": 0x400, "securitychange": 0x800, "renameoldname": 0x1000, "renamenewname": 0x2000,
    "indexablechange": 0x4000, "basicinfochange": 0x8000, "hardlinkchange": 0x10000,
    "compressionchange": 0x20000, "encryptionchange": 0x40000, "objectidchange": 0x80000,
    "reparsepointchange": 0x100000, "streamchange": 0x200000, "transactedchange": 0x400000,
    "integritychange": 0x800000, "close": 0x80000000,
}


SD_CONTROL = {
    "seownerdefaulted": 0x1, "segroupdefaulted": 0x2, "sedaclpresent": 0x4, "sedacldefaulted": 0x8,
    "sesaclpresent": 0x10, "sesacldefaulted": 0x20, "sedacluntrusted": 0x40, "seserversecurity": 0x80,
    "sedaclautoinheritreq": 0x100, "sesaclautoinheritreq": 0x200, "sedaclautoinherited": 0x400,
    "sesaclautoinherited": 0x800, "sedaclprotected": 0x1000, "sesaclprotected": 0x2000,
    "sermcontrolvalid": 0x4000, "seselfrelative": 0x8000,
}


def sds_hash(value) -> int:
    """A security descriptor's hash as a number: Forensickle writes it as a
    number in hex, MFTECmd as its four bytes in the order stored."""
    text = str(value).strip()
    if text.casefold().startswith("0x"):
        return int(text, 16)
    return int.from_bytes(bytes.fromhex(text), "little")


def flag_sum(names: dict, what: str):
    """A comparator for flags one side gives as a number and the other as
    names joined with | (or as a number, where it has no name for a bit)."""
    def total(value) -> int:
        if isinstance(value, (int, float)):
            return int(value)
        text = str(value).strip()
        if text.lstrip("-").isdigit():
            return int(text) & 0xFFFFFFFF
        try:
            return sum(names[name.strip().casefold()] for name in text.split("|") if name.strip())
        except KeyError as unknown:
            raise ValueError(f"unknown {what} {unknown}") from None
    return total


def si_flags(value) -> int:
    """A file's attribute flags as one number, from the number or from the
    names MFTECmd writes them with."""
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    if text.lstrip("-").isdigit():
        return int(text) & 0xFFFFFFFF
    try:
        return sum(SI_FLAGS[name.strip().casefold()] for name in text.split("|") if name.strip())
    except KeyError as unknown:
        raise ValueError(f"unknown attribute flag {unknown}") from None


EVTX_LEVELS = {"logalways": 0, "critical": 1, "error": 2, "warning": 3, "info": 4, "verbose": 5,
               "success": 8, "failure": 16}
EVTX_KEYWORDS = {
    "audit failure": 0x8010000000000000, "audit success": 0x8020000000000000, "time": 0x8000000000000010,
    "state": 0x8000000000000080, "reboot": 0x8000000000000040, "installation": 0x8000000000000018,
    "download": 0x8000000000000014, "audit success, classic": 0x8080000000000000, "classic": 0x8000000000000000,
}


def evtx_level(value) -> int:
    """An event's level as its number, from the number or EvtxECmd's name
    for it."""
    text = str(value).strip().casefold()
    return EVTX_LEVELS[text] if text in EVTX_LEVELS else int(float(text))


def evtx_keywords(value) -> int:
    """An event's keywords as one number, from hex or from the name
    EvtxECmd gives the common ones."""
    text = str(value).strip().casefold()
    return EVTX_KEYWORDS[text] if text in EVTX_KEYWORDS else int(text, 16)


_ISO_TIME = re.compile(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d(?:\.\d+)?)Z?")


_REG_TYPES = {"regnone": "0", "regresourcelist": "8", "regfullresourcedescriptor": "9",
              "regfullresourcedescription": "9", "regresourcerequirementslist": "10",
              "regfiletime": "16"}
_DASHED_HEX = re.compile(r"(?:[0-9A-Fa-f]{2}-)+[0-9A-Fa-f]{2}")


def reg_type(value):
    """A registry type as REG_EXPAND_SZ, as RegExpandSz, or by number for
    the ones only one of the tools has a name for. RECmd's RegUnknown says
    nothing that can be compared."""
    name = str(value).strip().casefold().replace("_", "")
    if name == "regunknown":
        return None
    # A device's properties are kept with a type whose upper half is set
    # (0xFFFF0011); RECmd gives the lower half.
    if name.isdigit():
        return str(int(name) & 0xFFFF)
    return _REG_TYPES.get(name, name)


def reg_data(value):
    text = str(value).strip()
    if text == "(Binary data)":
        return None
    if _DASHED_HEX.fullmatch(text):
        return text.replace("-", "").casefold()
    # A single byte has no dash to tell it by, and the tools differ in case.
    if re.fullmatch(r"[0-9A-Fa-f]{2}", text):
        return text.casefold()
    return text


def evtx_payload(value):
    """An event's own values, in a form two tools' layouts can be compared
    in: every letter and digit of every value, sorted. The tools name and
    nest the values differently, join lists differently and write hex,
    binary and identifiers in different cases and with different
    punctuation; what each value says is the same."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            pass
    found: list[str] = []

    def walk(node):
        if isinstance(node, dict):
            for key, inner in node.items():
                # A value's name, which one tool keeps as an attribute and
                # the other as the key.
                if key in ("@Name", "@xmlns") or key.startswith("@xmlns:"):
                    continue
                walk(inner)
        elif isinstance(node, list):
            for inner in node:
                walk(inner)
        elif node is not None:
            # A time, with or without the T and Z of the form events use.
            found.append(_ISO_TIME.sub(r"\1 \2", str(node)))

    walk(value)
    letters = sorted(c for text in found for c in text.casefold() if c.isalnum())
    return "".join(letters) or None


def shell_path(value) -> str:
    """A place as Explorer stores it, from the drive or server on. The
    tools name what comes before differently: This PC or nothing in front of
    a drive, and a desktop folder by its name or by its identifier's. A
    drive by itself is written with its backslash by one tool and without
    by another, and one writes two between a drive and a file kept at its
    top; neither says anything about the place."""
    text = str(value).strip().casefold()
    first, _, rest = text.partition("\\")
    if first in ("this pc", "my computer"):
        text, (first, _, rest) = rest, rest.partition("\\")
    if len(first) == 2 and first[1] == ":":
        return (first + "\\" + rest.lstrip("\\")).rstrip("\\")
    if text.startswith("\\\\"):
        return text
    return rest


LINK_FLAG_NAMES = {"reserved0": "unused1", "reserved1": "unused2", "resvolumelabel": "volumelabel",
                   "readonly": "readonly", "sparsefile": "sparse"}
LINK_BLOCKS = {"trackerdatabaseblock": "tracker", "propertystoredatablock": "propertystore",
               "environmentvariabledatablock": "environmentvariables", "specialfolderdatablock": "specialfolder",
               "knownfolderdatablock": "knownfolder", "iconenvironmentdatablock": "iconenvironment",
               "consoledatablock": "console", "consolefedatablock": "consolecodepage",
               "darwindatablock": "installer", "shimdatablock": "shim",
               "vistaandaboveidlistdatablock": "vistaandaboveidlist"}


def name_set(renamed: dict, prefix: str = ""):
    """A comparator for a list of names (a shortcut's flags, its target's
    attributes, its blocks of extra data) that two tools spell differently:
    the names without case, spaces or underscores, in order."""
    def names(value) -> str | None:
        found = set()
        for name in re.split(r"[,|]", str(value)):
            name = re.sub(r"[\s_]", "", name).casefold()
            if name.startswith(prefix):
                name = name[len(prefix):]
            if name and name not in ("0", "none"):
                found.add(renamed.get(name, name))
        return ", ".join(sorted(found)) or None
    return names


def link_drive_type(value) -> str | None:
    """A shortcut's kind of drive, from Forensickle's word for it or the
    sentence LECmd writes."""
    text = str(value).strip().casefold()
    for start, kind in (("(none)", None), ("unknown", "unknown"), ("no root", "no_root_directory"),
                        ("no_root", "no_root_directory"), ("removable", "removable"), ("fixed", "fixed"),
                        ("remote", "network"), ("network", "network"), ("optical", "cdrom"), ("cdrom", "cdrom"),
                        ("ram", "ramdisk")):
        if text.startswith(start):
            return kind
    return text


def link_id_path(value) -> str | None:
    """The steps a shortcut stores, as a path. Where they do not lead to a
    file or folder (a control panel page, the results of a search, a name
    kept as a reference into a program), LECmd writes its own name for the
    place, which is not compared."""
    text = str(value).strip().casefold()
    if text.startswith(("controlpanelhome", "clsid_searchfolder", "@")):
        return None
    # JLECmd writes two separators after a drive it read from inside
    # another item.
    path = shell_path(value)
    return path[:2] + path[2:].replace("\\\\", "\\") if path else path


def show_window(value) -> str:
    text = str(value).strip().casefold()
    return {"swnormal": "normal", "swmaximize": "maximized", "swshowminnoactive": "minimized"}.get(text, text)


def number_or_hex(value) -> float:
    text = str(value).strip()
    return float(int(text, 16)) if text.casefold().startswith("0x") else float(text)


def user_hive(value) -> str:
    text = str(value).strip().replace("/", "\\").casefold()
    if text.endswith(".csv"):
        user, _, kind = text[:-4].rpartition("_")
        return f"{user}|{kind}"
    parts = text.split("\\")
    user = parts[parts.index("users") + 1] if "users" in parts[:-1] else ""
    return f"{user}|{'usrclass' if parts[-1] == 'usrclass.dat' else 'ntuser'}"


# The kinds of network interface SrumECmd names, by the number each has.
INTERFACE_TYPES = {
    "other": 1, "ethernet_csmacd": 6, "iso88025_tokenring": 9, "ppp": 23, "software_loopback": 24, "atm": 37,
    "prop_virtual": 53, "ieee80211": 71, "tunnel": 131, "l2_vlan": 135, "l3_ipvlan": 136, "ieee1394": 144,
    "wwanpp": 243, "wwanpp2": 244,
}


def interface_type(value) -> float:
    """The number of a kind of network interface, from the number or from
    the name SrumECmd gives the ones it knows (IF_TYPE_IEEE80211)."""
    text = str(value).strip().casefold()
    try:
        return float(text)
    except ValueError:
        pass
    name = text.removeprefix("if_type_")
    if name not in INTERFACE_TYPES:
        raise ValueError(f"no number is known here for the interface type {value!r}")
    return float(INTERFACE_TYPES[name])


def us_time_seconds(value) -> int:
    """UTC epoch seconds from `11/16/2021 19:18:00 +00:00`, as .NET writes
    a time when it is told nothing else, or from epoch milliseconds."""
    match = re.match(r"^(\d\d)/(\d\d)/(\d{4}) (\d\d:\d\d:\d\d) ([+-]\d\d:\d\d)$", str(value).strip())
    if not match:
        return epoch_ms(value) // 1000
    month, day, year, clock, zone = match.groups()
    return epoch_ms(f"{year}-{month}-{day}T{clock}{zone}") // 1000


def prefetch_version(value) -> int:
    """The number of a prefetch format, from the number or from the Windows
    versions PECmd names it by."""
    text = str(value).strip()
    if text.isdigit():
        return int(text)
    for words, number in (("XP", 17), ("Vista", 23), ("8.0", 26), ("Windows 10", 30), ("Windows 11", 31)):
        if words in text:
            return number
    raise ValueError(text)


def uwp_value(value, whole_numbers: bool = False):
    """A packaged app's setting, as Forensickle gives it (a number, true or
    false, text or a list) or as RECmd's plugin writes it: lists in square
    brackets, bytes as 0x07, points and rectangles as {X=1,Y=2}, a time
    span as days.hours:minutes:seconds. `whole_numbers` drops fractions,
    as the plugin does for points, sizes and rectangles."""
    if value is None:
        return None

    def flat(item):
        if isinstance(item, list):
            for inner in item:
                yield from flat(inner)
        else:
            yield item

    def one(text: str):
        text = text.strip()
        if text.casefold() in ("true", "false"):
            return text.casefold()
        span = re.fullmatch(r"(-)?(?:(\d+)\.)?(\d\d):(\d\d):(\d\d)(?:\.(\d{1,7}))?", text)
        if span:
            sign, days, hours, minutes, seconds, part = span.groups()
            ticks = (((int(days or 0) * 24 + int(hours)) * 60 + int(minutes)) * 60 + int(seconds)) * 10_000_000
            ticks += int((part or "").ljust(7, "0") or 0)
            return -ticks if sign else ticks
        try:
            number = int(text, 16) if text.casefold().startswith("0x") else int(text)
        except ValueError:
            try:
                number = float(text)
            except ValueError:
                return text
        return int(number) if whole_numbers else number

    if isinstance(value, list):
        return tuple(one(str(item)) for item in flat(value))
    text = str(value).strip()
    if text.startswith("[") and text.endswith("]"):
        inner = re.sub(r"[{}]|\b[A-Za-z]+=", "", text[1:-1])
        return tuple(one(part) for part in inner.split(",")) if inner.strip() else ()
    if text.startswith("{") and text.endswith("}"):
        return tuple(one(part) for part in re.sub(r"[{}]|\b[A-Za-z]+=", "", text).split(","))
    return one(text)


def local_or_utc_time(value):
    """UTC epoch milliseconds from a time one tool writes as the machine's
    clock showed it, with no zone (`2024-03-01 09:15:00`), and the other
    has turned into UTC. The time without a zone is taken to be in the
    zone of the machine the comparison runs on, which is the machine both
    tools read."""
    text = str(value).strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", text):
        moment = datetime.strptime(text.replace("T", " "), "%Y-%m-%d %H:%M:%S")
        return int(moment.astimezone().timestamp()) * 1000
    return epoch_ms(value) // 1000 * 1000


def added_texts(value):
    """The text each change to a Notepad tab added, in order: from a list
    of the texts, or a list of changes each holding its own."""
    if not isinstance(value, list):
        return None
    texts = tuple((item.get("added") if isinstance(item, dict) else item) or "" for item in value)
    return texts or None


def written_time(value):
    """Whole seconds from a time one tool writes month first
    (`11/23/2025 16:31:44`), which is UTC, or from a time written any
    other way."""
    text = str(value).strip()
    if re.fullmatch(r"\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}", text):
        moment = datetime.strptime(text, "%m/%d/%Y %H:%M:%S").replace(tzinfo=timezone.utc)
        return int(moment.timestamp())
    return epoch_ms(value) // 1000


def text_or_hex(value):
    """Text, from text or from `0x` and the hexadecimal digits of its
    bytes. Bytes that are not text stay as their digits."""
    text = str(value)
    if re.fullmatch(r"0x(?:[0-9A-Fa-f]{2})+", text):
        try:
            return bytes.fromhex(text[2:]).decode("utf-8")
        except UnicodeDecodeError:
            return "0x" + text[2:].upper()
    return text


def base64_or_twice(value) -> str:
    """Base64 as it is, or what it holds where that is base64 again."""
    import base64
    import binascii
    text = str(value).strip()
    try:
        inner = base64.b64decode(text, validate=True).decode("ascii")
        base64.b64decode(inner, validate=True)
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return text
    return inner if inner else text


# The bit of a change's flags that each of Velociraptor's names for one
# stands for, as seen on every record of a Mac's log of changes.
FSEVENT_BITS = {
    "fse_create_file": 0, "fse_delete": 1, "fse_stat_changed": 2, "fse_rename": 3, "fse_content_modified": 4,
    "fse_finder_info_changed": 6, "fse_create_dir": 7, "fse_chown": 8, "fse_xattr_modified": 9,
    "fse_xattr_removed": 10, "fse_clone": 14, "fse_mode_last_hlink": 19, "fse_mode_hlink": 20,
    "issymboliclink": 22, "isfile": 23, "isdirectory": 24,
}


def fsevent_flags(value):
    """A change's flags as their number, from the number or from the
    names of the flags set. A name not known is left as it was written,
    so that it shows as a difference and is not passed over."""
    text = str(value).strip()
    if re.fullmatch(r"\d+(\.0)?", text):
        return int(float(text))
    names = [name.strip().casefold() for name in text.split(",") if name.strip()]
    if any(name not in FSEVENT_BITS for name in names):
        return text
    return sum(1 << FSEVENT_BITS[name] for name in names)


def guid_or_bytes(value):
    """A GUID, from one written as a GUID or as the 32 hexadecimal digits of
    its bytes in the order they are stored (the first three parts are
    stored backwards). All zeroes is no GUID."""
    text = str(value).strip().strip("{}").casefold()
    if re.fullmatch(r"[0-9a-f]{32}", text):
        raw = bytes.fromhex(text)
        text = "-".join([raw[3::-1].hex(), raw[5:3:-1].hex(), raw[7:5:-1].hex(), raw[8:10].hex(), raw[10:].hex()])
    return None if set(text) <= set("0-") else text


def policy_category(value) -> str:
    """A password policy's category, as the system names it
    (policyCategoryPasswordContent) or as a word (password_content)."""
    text = str(value).strip()
    text = text[len("policyCategory"):] if text.startswith("policyCategory") else text
    out = []
    for i, ch in enumerate(text):
        if ch.isupper() and i and text[i - 1] != "_":
            out.append("_")
        out.append(ch.lower())
    return "".join(out)


COMPARATORS = {
    "policy_category": policy_category,
    "text": lambda v: str(v).strip().casefold(),
    "exact": lambda v: v,
    # A GUID, written as one or as its bytes: see guid_or_bytes.
    "guid_or_bytes": guid_or_bytes,
    # A time one tool writes month first: see written_time.
    "written_time": written_time,
    # Text one tool writes as its bytes: see text_or_hex.
    "text_or_hex": text_or_hex,
    # A time to the second, from a tool that writes Expired for none.
    "time_or_expired": lambda v: (None if str(v).strip().casefold() == "expired" else epoch_ms(v) // 1000),
    # A word, whatever its case. A tool's Unknown says nothing.
    "word": lambda v: (None if str(v).strip().casefold() == "unknown" else str(v).strip().casefold()),
    # A size one tool gives in bytes and the other in thousands of bytes,
    # with a decimal point.
    "kilobytes": lambda v: (round(float(v) * 1000) if "." in str(v) else int(v)),
    # On and off, as a word or as 1 and 0. Off and nothing are the same.
    "on_off": lambda v: (True if str(v).strip().casefold() in ("on", "1", "1.0", "true") else None),
    "number": lambda v: float(v),
    # Paths differ in case and slash direction between tools, not in meaning.
    "path": lambda v: str(v).strip().replace("/", "\\").rstrip("\\").casefold(),
    # A file's path, from a source that may write it the way the kernel
    # does, with \??\ in front.
    "kernel_path": lambda v: (str(v).strip().removeprefix("\\??\\").replace("/", "\\")
                              .rstrip("\\").casefold()),
    # DOMAIN\user and user name the same account.
    "account": lambda v: str(v).strip().split("\\")[-1].casefold(),
    # A certificate serial number is a number: leading zeros do not change it.
    "serial": lambda v: str(v).strip().casefold().lstrip("0"),
    "x500": x500_name,
    # A port, where one tool writes 0 and another nothing for "no port".
    "port": lambda v: float(v),
    # Timestamps, compared to the millisecond whatever form each side uses.
    "time": epoch_ms,
    # For a tool that writes the year 1 where it could not read a date.
    "time_or_unset": lambda v: None if str(v).startswith("0001-") else epoch_ms(v),
    # A time from a FILETIME, where both the least .NET time and the
    # FILETIME of zero (1601-01-01) mean that none was kept.
    "filetime_or_unset": lambda v: (None if str(v).startswith(("0001-", "1601-"))
                                    else epoch_ms(v)),
    # RECmd's words in brackets for something it did not find, such as
    # "(unknown)" or "(UserChoice key not present)": nothing.
    "paren_none": lambda v: (None if re.fullmatch(r"\(.*\)", str(v).strip())
                             else str(v).strip()),
    # Names in a list joined with commas or semicolons, in their order.
    "ordered_list": lambda v: (tuple(part.strip() for part in re.split(r"[;,]", str(v))
                                     if part.strip()) or None),
    # The names in a list of commands, in any order, without the kind
    # Forensickle writes after each name ("Get-Thing (Cmdlet)").
    "command_names": lambda v: tuple(sorted(
        re.sub(r"\s*\([^()]*\)$", "", str(name)).strip().casefold()
        for name in (v if isinstance(v, list) else [v]) if str(name).strip())),
    # A time written after a label ("Timestamp: 2024-03-01 00:00:00"), to
    # the second.
    "prefixed_time_seconds": lambda v: epoch_ms(re.sub(r"^[^:]*:\s*", "", v)
                                                if isinstance(v, str) else v) // 1000,
    # A calendar date or a date and time, whichever way each side writes it.
    "date": lambda v: date_ms(v),
    # True and false, as a word or as 1 and 0.
    "flag": lambda v: str(v).strip().casefold() in ("true", "1"),
    # Whole seconds, from a tool that writes the year 1 or 1601 for "no time".
    "time_seconds_or_unset": lambda v: (None if str(v).startswith(("0001-", "1601-")) else epoch_ms(v) // 1000),
    # Yes and no as words; anything else (a tool's "NA") says nothing.
    "yes_no": lambda v: {"yes": True, "true": True, "1": True, "no": False, "false": False, "0": False}.get(
        str(v).strip().casefold()),
    # A time with no zone, to the second, however the two are separated.
    "local_seconds": lambda v: str(v).strip().replace("T", " ")[:19],
    # The same, to the minute.
    "local_minutes": lambda v: str(v).strip().replace("T", " ")[:16],
    # What the user allowed an Office document, as each tool words it.
    "trust_action": lambda v: {"enable editing": "editing_enabled", "enable content/macros": "macros_enabled"}.get(
        str(v).strip().casefold(), str(v).strip().casefold()),
    # A list one tool gives as a list and another with commas between.
    "comma_list": lambda v: ",".join(map(str, v)) if isinstance(v, list) else str(v).replace(" ", ""),
    # A 32-bit number one tool gives signed and another unsigned.
    "u32": lambda v: int(float(v)) % (1 << 32),
    # An extension's version: one tool gives the folder it is in, which
    # has a count after the version.
    "extension_version": lambda v: re.sub(r"_\d+$", "", str(v).strip()),
    # An extension's author: text, or an address inside an object.
    "extension_author": lambda v: (v.get("email") if isinstance(v, dict)
                                   else (m.group(1) if (m := re.search(r"'email': '([^']*)'", str(v))) else str(v))),
    # A time one tool gives in milliseconds and another in seconds with a
    # fraction: both in milliseconds.
    "unix_time": lambda v: (int(float(v) * 1000) if isinstance(v, (int, float, str))
                            and str(v).replace(".", "", 1).isdigit() and float(v) < 1e11 else epoch_ms(v)),
    # Whether there is a description at all, whatever it says.
    "labelled": lambda v: True if str(v).strip() else None,
    # A cookie's priority, as the browser's number or its name.
    "cookie_priority": lambda v: {"0": "low", "1": "medium", "2": "high"}.get(str(v).strip(), str(v).strip().casefold()),
    # A name one tool writes as words and another runs together.
    "squashed": lambda v: "".join(str(v).casefold().split()),
    # Text, from a source that writes <none> where there is nothing.
    "none_word": lambda v: None if str(v).strip().casefold() == "<none>" else str(v).strip(),
    # A SHA-1, from a tool that writes a sentence where there is none.
    "sha1_or_none": lambda v: (str(v).strip().casefold()
                               if re.fullmatch(r"[0-9a-fA-F]{40}", str(v).strip()) else None),
    # WMI's own way of writing a time: local time, then minutes ahead of UTC.
    "wmi_time": wmi_time,
    # For a tool that only reports whole seconds.
    "time_seconds": lambda v: epoch_ms(v) // 1000,
    # Where something is, as a path or as the file address of the same
    # path: with what an address escapes written out, and no slash at the end.
    "file_url_path": lambda v: unquote(re.sub(r"^file://", "", str(v).strip())).rstrip("/"),
    # TCP states, which some tools abbreviate.
    "tcp_state": lambda v: {"ESTAB": "ESTABLISHED", "SYN_RCVD": "SYN_RECV", "FIN_WAIT_1": "FIN_WAIT1",
                            "FIN_WAIT_2": "FIN_WAIT2", "CLOSED": "CLOSE",
                            # What some tools write for a socket with no state (UDP).
                            "NONE": None}.get(str(v).strip().upper(), str(v).strip().upper()),
    # A command line as its arguments: tools that rebuild the line from the
    # argument list quote it their own way.
    "argv": lambda v: " ".join(str(v).replace('"', "").replace("'", "").split()),
    # Windows has no file behind its kernel pseudo-processes, so each tool
    # names them its own way: pid 0 is "[System Process]" to Windows and
    # "System Idle Process" to Task Manager and the tools that follow it.
    "process_name": lambda v: {"system idle process": "[system process]",
                               "memcompression": "memory compression"}.get(str(v).strip().casefold(),
                                                                           str(v).strip().casefold()),
    # A program name, where one tool writes "Unassociated" for a file that
    # belongs to no program and another writes nothing.
    "unassociated": lambda v: None if str(v).strip().casefold() == "unassociated" else str(v).strip(),
    # For a tool that writes False where the source records nothing: only a
    # true is a statement about the record.
    "true_only": lambda v: True if str(v).strip().casefold() in ("true", "1") else None,
    # Likewise for a tool that writes 0 where the source records nothing.
    "nonzero": lambda v: float(v) or None,
    # For a tool that trims each value.
    "stripped": lambda v: str(v).strip(),
    # Registry text whose stored length is odd ends in half a character,
    # which one tool drops and another writes as a replacement character.
    "reg_text": lambda v: str(v).rstrip("\ufffd\x00").strip(),
    # The control set a record belongs to, as a number or as the path of a
    # key inside it ("ROOT\\ControlSet001\\Services").
    "control_set": lambda v: (int(m.group(1)) if (m := re.search(r"controlset(\d+)", str(v), re.I))
                              else int(float(v))),
    # When a service starts, as Windows stores it (0 to 4) or as RECmd names
    # it. RECmd writes Disabled for a key with no Start value too, so
    # disabled and "not stated" cannot be told apart and count as the same.
    "service_start": lambda v: {"boot": 0, "0": 0, "system": 1, "1": 1, "automatic": 2, "2": 2,
                                "manual": 3, "3": 3, "disabled": None, "4": None}.get(
        str(v).strip().casefold().removesuffix(".0"), str(v).strip()),
    # What a service is, as Windows stores it or as RECmd names it: one name
    # for each bit it knows, or the number. RECmd writes Adapter for a key
    # with no Type value, so Adapter counts as "not stated".
    "service_type": lambda v: service_type(v),
    # RECmd writes both when a service has a ServiceDll in its own key and
    # in Parameters. The one in Parameters is the one compared.
    "service_dll": lambda v: (str(v).split("/ Parameter ServiceDll:", 1)[1].strip() or None
                              if str(v).startswith("Services ServiceDll:") else str(v).strip()),
    # A list one tool separates with spaces and another with "; ".
    "words": lambda v: " ".join(str(v).replace(";", " ").split()),
    # A name RECmd shows with the label it has in the key ("Ven_Generic").
    "device_part": lambda v: re.sub(r"^(ven|prod|rev)_", "", str(v), flags=re.I),
    # A description stored as a reference with its text after a semicolon
    # ("@usb.inf,%x%;USB Composite Device"), which RECmd shows as the text.
    "after_semicolon": lambda v: str(v).split(";")[-1].strip(),
    # A part of a storage device's name with its label, as RECmd's SCSI
    # plugin gives it ("Ven_NVMe"): the name alone.
    "storage_part": lambda v: re.sub(r"^(?i:ven|prod|rev)_", "", str(v)),
    # A number written in hex, with or without leading zeros.
    "hex": lambda v: int(str(v).strip(), 16),
    # Bytes written in hex, with or without "0x" before each.
    "hex_bytes": lambda v: "".join(str(v).casefold().replace("0x", "").split()),
    # A count, which one tool leaves empty where there is nothing to count.
    "count": lambda v: 0 if v is None or str(v).strip() == "" else int(float(v)),
    "sd_control": flag_sum(SD_CONTROL, "security descriptor flag"),
    "sds_hash": sds_hash,
    # An attribute's type, which MFTECmd names as words run together
    # ("IndexAllocation") and Forensickle as NTFS does ("$INDEX_ALLOCATION").
    "attribute_type": lambda v: {"volumeversionobjectid": "objectid"}.get(
        (t := str(v).strip().casefold().replace("$", "").replace("_", "")), t),
    # A list, which one tool gives as a list and another joins with commas.
    # PECmd joins each volume's folders and runs the volumes together, so
    # the separators themselves are left out of the comparison.
    "joined": lambda v: (", ".join(map(str, v)) if isinstance(v, list) else str(v)).replace(", ", "").casefold(),
    "prefetch_version": prefetch_version,
    # A path in a file table, which one tool starts at the drive and
    # another at a dot.
    "mft_path": lambda v: (lambda t: "." + t[2:] if len(t) > 1 and t[1] == ":" else t)(str(v).strip()).casefold(),
    "si_flags": si_flags,
    "usn_reasons": flag_sum(USN_REASONS, "change journal reason"),
    # The last part of a path: a file by its name, wherever it was read from.
    "file_name": lambda v: str(v).strip().replace("/", "\\").rstrip("\\").split("\\")[-1].casefold(),
    # An identifier with or without braces, in either case.
    "guid": lambda v: str(v).strip().strip("{}").casefold(),
    # A task by its place under the Tasks folder, with or without the
    # backslash it starts with.
    "task_name": lambda v: str(v).strip().lstrip("\\").casefold(),
    # The first of several where a tool gives a list, the value otherwise.
    "first_item": lambda v: (v[0] if v else None) if isinstance(v, list) else v,
    # A hardware address however its bytes are separated; one of no bytes
    # or all zeros is no address.
    "mac": lambda v: (lambda h: h if h.strip("0") else None)("".join(c for c in str(v).casefold() if c in "0123456789abcdef")),
    # A place as Explorer stores it, with or without the name of the
    # desktop's own folder for the machine in front of the drive.
    "shell_path": shell_path,
    # RECmd names the list of all recent documents by its key; Forensickle
    # gives no extension for it.
    "recent_extension": lambda v: None if str(v).strip().casefold() in ("recentdocs", "none", "") else str(v).strip().casefold(),
    # Whose hive, and which of the two: from the hive's path, or from the
    # name SBECmd gives the table it writes for it.
    "user_hive": user_hive,
    # A shortcut's flags, its target's attributes and its extra blocks.
    "link_flags": name_set(LINK_FLAG_NAMES),
    "link_attributes": name_set(LINK_FLAG_NAMES, "fileattribute"),
    "link_blocks": name_set(LINK_BLOCKS),
    "link_drive_type": link_drive_type,
    "show_window": show_window,
    # Firefox's kinds of visit, with or without the browser's own prefix.
    "firefox_visit_type": lambda v: str(v).strip().casefold().removeprefix("transition_"),
    # A program's path, where one tool names the Windows folder it starts
    # with and the other gives that folder's identifier.
    "after_known_folder": lambda v: (lambda t: t.split("\\", 1)[1] if "\\" in t and t[1:3] != ":\\" else t)(
        str(v).strip().casefold()),
    # What a program called an activity; WxTCmd adds the program's name
    # in brackets after it.
    "timeline_display": lambda v: re.sub(r"\s*\([^()]*\)$", "", str(v).strip()),
    # A description that is not text: each tool says so in its own words.
    "timeline_payload": lambda v: None if str(v).casefold().startswith("(binary") else str(v).strip(),
    # Text from a stream some programs end with a terminator, which one
    # tool keeps and the other drops.
    "no_nul": lambda v: str(v).replace("\0", "").strip(),
    # A path one tool writes with the prefix for reading a volume directly.
    "volume_path": lambda v: (lambda t: t[4:] if t.startswith(("\\\\.\\", "\\\\?\\")) else t)(
        str(v).strip().replace("/", "\\").rstrip("\\").casefold()),
    "link_id_path": link_id_path,
    # A file table record number, where one tool writes 0 for none.
    "mft_number": lambda v: number_or_hex(v) or None,
    # A number one tool writes in decimal and the other as 0x...
    "number_or_hex": number_or_hex,
    # A volume serial number, with or without the dash in the middle.
    "volume_serial": lambda v: "".join(c for c in str(v).casefold() if c in "0123456789abcdef").lstrip("0"),
    # An identifier, where all zeros is one tool's way of writing none.
    "droid": lambda v: (lambda t: None if not t.strip("0-") else t)(str(v).strip().strip("{}").casefold()),
    # A path a tool adds its own explanation to after an arrow.
    "before_arrow": lambda v: str(v).split(" ==> ")[0].strip().casefold(),
    "evtx_level": evtx_level,
    "evtx_keywords": evtx_keywords,
    "evtx_payload": evtx_payload,
    # MFTECmd writes a sentence where a stream's text is kept outside the
    # record, which is not something the table holds.
    "zone_text": lambda v: None if str(v).startswith("(Zone.Identifier data is non-resident") else str(v).strip(),
    # Where a link points, with or without the prefix Windows puts before a
    # full path.
    # A target ending in \\?? is MFTECmd reading past the name it meant to.
    "link_target": lambda v: (lambda t: None if t.endswith("\\??") else t[4:] if t.startswith(("\\\\?\\", "\\??\\")) else t)(str(v).strip().casefold()),
    # posix, windows, dos_windows however they are spelled.
    "squashed": lambda v: str(v).strip().replace("_", "").replace(" ", "").casefold(),
    # The first of several given together.
    "first_listed": lambda v: str(v).split(", ")[0].strip().casefold(),
    # A registry key by its own name, whether or not the path to it is given.
    "key_leaf": lambda v: str(v).strip().rstrip("\\").split("\\")[-1].casefold(),
    # What a MountedDevices value holds, as hex or as RECmd describes it.
    "mounted_data": lambda v: mounted_data(v),
    # A hive, named by where it was on the endpoint or by where its
    # collected copy was put ("...\\sources\\C\\Users\\a\\NTUSER.DAT").
    "hive_file": lambda v: re.sub(r"^.*\\sources\\", "", str(v).replace("/", "\\").casefold()).replace(":", ""),
    # A packaged app's setting: see uwp_value.
    "uwp_value": uwp_value,
    "uwp_shape": lambda v: uwp_value(v, True),
    # Bytes, as hex digits run together or as [0x01, 0x02].
    "byte_list": lambda v: re.sub(r"0x|[^0-9a-f]", "", str(v).casefold()),
    # The number a name ends with: c12 is 12.
    "trailing_number": lambda v: (lambda m: int(m.group(1)) if m else None)(re.search(r"(\d+)$", str(v).strip())),
    # A time with no zone against the same time in UTC: see local_or_utc_time.
    "local_or_utc_time": local_or_utc_time,
    # What each change to a Notepad tab added: see added_texts.
    "added_texts": added_texts,
    # A server's name, with or without the port after it.
    "host_no_port": lambda v: re.sub(r":\d+$", "", str(v).strip().casefold()) or None,
    # Identifiers in a list, whatever their case and punctuation.
    "id_list": lambda v: tuple(re.sub(r"[^0-9a-f]", "", str(item).casefold())
                               for item in (v if isinstance(v, list) else [v])) or None,
    # BitLocker's kinds of volume and states of protection, as either tool
    # words them.
    "bitlocker_volume_type": lambda v: {"os volume": 0, "operating system volume": 0, "fixed data volume": 1,
                                        "removable data volume": 2}.get(str(v).strip().casefold(), str(v)),
    "bitlocker_protection": lambda v: {"unprotected (off)": 0, "off": 0, "protected (on)": 1, "on": 1,
                                       "protection unknown": 2, "unknown": 2}.get(str(v).strip().casefold(), str(v)),
    # Which of BitLocker's two keys a value is under, however the path to
    # it is written.
    "bitlocker_key": lambda v: ("policy" if "policies\\microsoft\\fve" in str(v).casefold().replace("/", "\\")
                                else "control"),
    # Where a module begins in memory: `7ff610000000-7ff610012000`, or
    # `0x00007ff610000000`.
    "range_start": lambda v: int(str(v).strip().split("-")[0], 16),
    # Which certificate store a path is in: the machine's own, or the one
    # Group Policy writes.
    "cert_location": lambda v: ("policy" if str(v).strip().casefold() == "policy"
                                or "\\policies\\" in str(v).casefold() else "machine"),
    # The first IPv4 address of several, or the one given.
    "first_ipv4": lambda v: (next((str(a) for a in v if "." in str(a)), None) if isinstance(v, list)
                             else str(v).strip()),
    # A key's path, with or without the name of the hive's root key.
    "key_path": lambda v: re.sub(r"^root\\", "", str(v).strip().casefold()),
    # A value's type, as REG_EXPAND_SZ or as RegExpandSz.
    "reg_type": lambda v: reg_type(v),
    # A value's name. RECmd writes a key's unnamed value as "(default)".
    "reg_name": lambda v: None if str(v) == "(default)" else v,
    # A value's data in a list of every value: as `reg_value`, and bytes
    # written as lower-case hex or as upper-case pairs with dashes between.
    "reg_data": lambda v: reg_data(v),
    # Names in a list, or written out with commas between, in any order.
    "name_list": lambda v: tuple(sorted(
        str(name).strip().casefold()
        for name in (v if isinstance(v, list) else str(v).split(","))
        if str(name).strip())) or None,
    # RECmd's True and False, or a JSON true and false.
    "flag": lambda v: str(v).strip().casefold() in ("true", "1"),
    # Text compared without its spaces and line breaks, where one tool
    # keeps a line's end and the other runs the lines together.
    "text_no_space": lambda v: "".join(str(v).split()).casefold() or None,
    # Whether a code signature holds: osquery's 1 and 0, where Forensickle
    # says `valid`, `invalid`, `unsigned` or `unchecked`.
    "signature_valid": lambda v: str(v).strip().casefold() in ("true", "1", "valid"),
    # What a permission is asked for by, as the database's number or in
    # words.
    "tcc_client_type": lambda v: {"0": "bundle identifier", "1": "path",
                                  # As Velociraptor names the two.
                                  "console": "bundle identifier", "service/script": "path",
                                  }.get(str(v).strip().casefold(), str(v).strip()),
    # Whether a permission is given, from a tool that writes true or
    # false and one that names the decision.
    "tcc_allowed": lambda v: {"true": "allowed", "false": "denied",
                              "yes": "allowed", "no": "denied"}.get(str(v).strip().casefold(),
                                                                       str(v).strip().casefold()),
    # The word a permissions database holds where no second program is
    # named: nothing.
    "tcc_unused": lambda v: None if str(v).strip() in ("UNUSED", "") else str(v).strip(),
    # Whose background tasks these are: the identifier alone, from a tool
    # that writes a name it does not know in front of it.
    "btm_user": lambda v: re.sub(r"^.*\(([0-9A-Fa-f-]{36})\)$", r"\1", str(v).strip()).upper(),
    # Names, as a list or joined with bars, in any order.
    "bar_list": lambda v: tuple(sorted(str(part).strip().casefold()
                                       for part in (v if isinstance(v, list) else str(v).split("|"))
                                       if str(part).strip())) or None,
    # What was decided of a background task, as the number the file
    # holds or as the names of its bits.
    "btm_disposition": lambda v: (int(v) if isinstance(v, (int, float)) or str(v).strip().isdigit()
                                  else sum({"enabled": 1, "allowed": 2, "hidden": 4, "notified": 8}.get(
                                      part.strip().casefold(), 1 << 20) for part in str(v).split("|") if part.strip())),
    # Arguments, as a list or as one line with spaces between.
    "spaced_list": lambda v: " ".join(str(part) for part in v) if isinstance(v, list) else str(v).strip(),
    # A number one tool writes after a label, among other things
    # ("VisitCount=3, Hidden=0").
    "labelled_visit_count": lambda v: float(re.search(r"VisitCount=(\d+)", str(v)).group(1)
                                            if "VisitCount=" in str(v) else v),
    # How much of a download arrived, from a tool that writes it before
    # the whole ("Received Bytes = 10/20").
    "labelled_received_bytes": lambda v: float(re.search(r"=\s*(\d+)", str(v)).group(1)
                                               if "=" in str(v) else v),
    # The browser and profile a file belongs to, from its path.
    "chromium_profile": lambda v: (lambda m: "/".join(m.groups()).casefold() if m else str(v))(re.search(
        r"(Google[/\\]Chrome|Microsoft Edge|BraveSoftware[/\\]Brave-Browser)[/\\]([^/\\]+)", str(v))),
    # The part of Safari's bookmarks one is in, by the file's name for
    # it or Forensickle's.
    "safari_root": lambda v: {"bookmarksbar": "bookmark_bar", "bookmarksmenu": "menu"}.get(
        str(v).strip().casefold(), str(v).strip().casefold()),
    # A cookie's domain, with or without the dot in front that says it
    # holds for all under it.
    "host_no_dot": lambda v: str(v).strip().lstrip(".").casefold(),
    # Yes, no and not known, as a tool writes them that has 1, 0 and -1.
    "one_zero_or_unknown": lambda v: {"1": True, "true": True, "0": False, "false": False}.get(
        str(v).strip().casefold()),
    # The kind of processor a program was built for, as the kernel's
    # number or by name.
    "cpu_type": lambda v: {"-1": None, "7": "i386", "16777223": "x86_64", "12": "arm", "16777228": "arm64",
                           "33554444": "arm64_32"}.get(str(v).strip(), str(v).strip()),
    # A time in seconds, from a tool that has it in seconds or in
    # milliseconds.
    "unix_seconds": lambda v: int(float(v)) // 1000 if float(v) > 1e11 else int(float(v)),
    # A port, where one tool writes 0 for none; an address, where one
    # writes the address that means any or nothing at all.
    "port_or_none": lambda v: int(float(v)) or None,
    # The folder a browser's cache is in, from a tool that names the
    # folder and one that names a file in the `Cache_Data` under it.
    "cache_folder": lambda v: str(v).strip().split("/Cache_Data")[0].rstrip("/"),
    # A reply's status, as its number or as the line it came in
    # ("HTTP/1.1 200 OK").
    "http_status": lambda v: (re.findall(r"(?<![\d.])\d{3}(?!\d)", str(v)) or [None])[0],
    "fsevent_flags": fsevent_flags,
    # A path with or without the stroke it begins with.
    "no_leading_slash": lambda v: str(v).strip().lstrip("/"),
    # Bytes written as base64, from a tool that writes them so twice
    # over: what it gives is the base64 of the base64.
    "base64_or_twice": base64_or_twice,
    # A socket's kind, where one tool says TCP or UDP and another also
    # says which family of address ("tcp6").
    "ip_protocol": lambda v: str(v).strip().casefold().rstrip("46"),
    "address_or_none": lambda v: None if str(v).strip() in ("", "0.0.0.0", "::", "*") else str(v).strip().casefold(),
    # What follows the equals sign, from a tool that writes a label
    # before a value ("uuid=...").
    "after_equals": lambda v: str(v).split("=", 1)[-1].strip(),
    # Names, as a list or in one text with commas or semicolons between.
    "listed": lambda v: tuple(str(part).strip() for part in (v if isinstance(v, list) else re.split(r"[;,]", str(v)))
                              if str(part).strip()) or None,
    # A value's data. RECmd's batch output does not show binary data, so
    # there is nothing to compare where it writes that it is binary.
    "reg_value": lambda v: None if str(v).strip() == "(Binary data)" else str(v).strip(),
    # A UserAssist name, where RECmd writes a folder Windows knows by a
    # name of its own and the registry holds its identifier.
    "known_folder_name": lambda v: known_folder_name(v),
    # A length of time, in milliseconds or as RECmd writes it
    # ("0d, 1h, 02m, 03s"), to the second.
    "duration_seconds": lambda v: duration_seconds(v),
    # A kind of network interface, by number or by SrumECmd's name for it.
    "interface_type": interface_type,
    # A time as .NET writes one by default, to the second.
    "us_time_seconds": us_time_seconds,
    # SrumECmd writes -1 where a table has no such column.
    "number_or_minus_one": lambda v: None if float(v) == -1 else float(v),
    # Covered, but not comparable value for value (volatile or derived).
    "skip": None,
}
EMPTY = (None, "", [], {})


class BadInput(Exception):
    pass


def load_mapping(artifact: str, reference: str) -> dict:
    path = MAPPINGS / f"{artifact}.json"
    if not path.is_file():
        raise BadInput(f"no mapping for artifact '{artifact}' (expected {path})")
    mapping = json.loads(path.read_text(encoding="utf-8"))
    refs = mapping.get("references", {})
    if reference not in refs:
        raise BadInput(f"'{artifact}' has no mapping for '{reference}' (it has: {', '.join(refs) or 'none'})")
    ref = dict(refs[reference])
    for mode in ref.get("compare", {}).values():
        if mode not in COMPARATORS and not mode.startswith("has_flag:"):
            raise BadInput(f"unknown compare mode '{mode}' in {path.name}")
    return ref


def read_text(path: Path) -> str:
    """Windows PowerShell's `>` writes UTF-16; everything else here is UTF-8."""
    raw = path.read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig")


def sampled(value, one_in: int) -> bool:
    """Whether a record is in a sample that keeps one record number in
    `one_in`. Both tools' rows are chosen by the same number, so the sample
    holds the same records on each side."""
    try:
        return int(str(value).strip()) % one_in == 0
    except ValueError:
        return True


def load_ours(path: Path, artifact: str, sample: tuple[str, int] | None = None) -> list[dict]:
    """The entries of a result or of a package. `sample` is (field, n): keep
    the entries whose field divides by n."""
    keep = (lambda row: sampled(row.get(sample[0]), sample[1])) if sample and sample[1] > 1 else (lambda row: True)
    if path.suffix.lower() == ".jsonl":
        with open(path, encoding="utf-8") as stream:
            return [row for row in (json.loads(line) for line in stream if line.strip()) if keep(row)]
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as package:
            name = f"results/{artifact}.json"
            if name not in package.namelist():
                raise BadInput(f"{path.name} has no parsed result for '{artifact}'")
            data = json.loads(package.read(name))
            # An artifact too large to hold keeps its entries one to a line,
            # in a file for each source.
            parts = data.get("entries_files") if isinstance(data, dict) else None
            if parts:
                rows = []
                for part in parts:
                    with package.open(part) as stream:
                        rows.extend(row for row in (json.loads(line) for line in stream if line.strip()) if keep(row))
                return rows
    else:
        data = json.loads(read_text(path))
    entries = data.get("entries") if isinstance(data, dict) else data
    if isinstance(entries, list):
        entries = [row for row in entries if keep(row)]
    if not isinstance(entries, list):
        raise BadInput(f"{path} is not a Forensickle result or package")
    return entries


def load_theirs(path: Path) -> list[dict]:
    """CSV or TSV by extension; otherwise JSON in any of the shapes tools
    emit: one array, one object per line, or several arrays back to back."""
    text = read_text(path)
    if path.suffix.lower() in (".csv", ".tsv"):
        delimiter = "\t" if path.suffix.lower() == ".tsv" else ","
        return list(csv.DictReader(text.splitlines(), delimiter=delimiter))
    rows: list = []
    decoder, position = json.JSONDecoder(), 0
    while True:
        while position < len(text) and text[position].isspace():
            position += 1
        if position >= len(text):
            break
        try:
            value, position = decoder.raw_decode(text, position)
        except json.JSONDecodeError as error:
            raise BadInput(f"{path} is not JSON, JSON lines, CSV or TSV: {error}") from error
        rows.extend(value if isinstance(value, list) else [value])
    rows = unwrap(rows)
    if not all(isinstance(r, dict) for r in rows):
        raise BadInput(f"{path} does not hold a list of records")
    return rows


def unwrap(rows: list) -> list:
    """Some tools wrap their records: `{"<name>": {"data": {"entries": [...]}}}`."""
    if len(rows) == 1 and isinstance(rows[0], dict) and len(rows[0]) == 1:
        (inner,) = rows[0].values()
        entries = inner.get("data", {}).get("entries") if isinstance(inner, dict) else None
        if isinstance(entries, list):
            return entries
    return rows


def lookup(record: dict, field: str):
    """`Hash.SHA256` reads a nested object, or a flat column of that name;
    `runs.0` reads the first of a list."""
    if field in record:
        return record[field]
    value = record
    for part in field.split("."):
        # `runs.0` is the first of a list.
        if isinstance(value, list) and part.isdigit():
            if int(part) >= len(value):
                return None
            value = value[int(part)]
        elif not isinstance(value, dict) or part not in value:
            return None
        else:
            value = value[part]
    return value


def explode(rows: list[dict], field: str | None) -> list[dict]:
    """One row per element where `field` holds a list. Tools disagree on
    whether a line naming three hosts is one record or three."""
    if not field:
        return rows
    out = []
    for row in rows:
        value = row.get(field)
        if isinstance(value, list) and value:
            out.extend({**row, field: item} for item in value)
        else:
            out.append(row)
    return out


def top_level(field: str) -> str:
    return field.split(".")[0]


def normalise(value, mode: str):
    # A flag one tool gives a column of its own and the other names in a
    # list of those that are set: `has_flag:<name>`.
    if mode.startswith("has_flag:"):
        if isinstance(value, list):
            return mode.split(":", 1)[1] in value
        return str(value).strip().casefold() in ("true", "1")
    if value in EMPTY:
        # A count one tool leaves empty where there is nothing to count is 0.
        return 0.0 if mode in ("port", "count") else None
    try:
        return COMPARATORS[mode](value)
    except (TypeError, ValueError):
        return str(value)


def compare(artifact: str, reference: str, ours: list[dict], theirs: list[dict]) -> dict:
    ref = load_mapping(artifact, reference)
    fields: dict[str, str | None] = ref["fields"]
    modes: dict[str, str] = ref.get("compare", {})
    key_fields: list[str] = ref.get("key", [])
    # field -> another field that must agree before the first is compared.
    # Used where two tools may legitimately examine different sources: a
    # signer is only comparable if both read the same signature.
    conditions: dict[str, str] = ref.get("when_same", {})
    fallbacks: dict[str, str] = ref.get("fallback_ours", {})
    record_tolerance = ref.get("record_tolerance", 0.0)
    value_tolerance = ref.get("value_tolerance", 0.0)
    # The share of a single field's values that may differ: {"field": share}.
    # A field named here is held to its own share and the rest to
    # `value_tolerance`, so an allowance one awkward field needs is not
    # given to the others.
    field_tolerances: dict[str, float] = ref.get("value_tolerances", {})
    # Fields in which a blank in the reference must be a blank in
    # Forensickle: a list of fields, or "all". Without it a pair in which
    # the reference has no value is not compared, since many tools leave
    # out what they did not look for; with it, a value Forensickle reports
    # where the reference has none is a difference.
    blank_must_match = ref.get("blank_is_blank", [])
    # Forensickle's records whose values are not compared, only that the
    # record is there: {"field": value}. For a record recovered from space
    # a file no longer uses, where what it pointed to may have been written
    # over since and each tool reads whatever is there now.
    presence_only: dict = ref.get("presence_only_where", {})
    for name, named in (("value_tolerances", field_tolerances),
                        ("blank_is_blank", [] if blank_must_match == "all" else blank_must_match)):
        unknown = sorted(f for f in named if not fields.get(f))
        if unknown:
            raise BadInput(f"{name} of '{artifact}'/{reference} names field(s) that are not mapped: "
                           f"{', '.join(unknown)}")
    # Where the reference writes a field with something Forensickle leaves
    # out (the name of a hive's top key at the start of every key's path):
    # {"field": [pattern, replacement]} rewrites the reference's.
    for field, (pattern, replacement) in ref.get("rewrite_theirs", {}).items():
        rewrite = re.compile(pattern)
        theirs = [
            {**row, field: rewrite.sub(replacement, str(row[field]))} if row.get(field) else row
            for row in theirs
        ]
    # Where the reference counts a place from a different point of the
    # same thing (the start of a record, where Forensickle gives the start
    # of what it holds): {"field": number} adds the number to the
    # reference's.
    for field, by in ref.get("shift_theirs", {}).items():
        theirs = [
            {**row, field: float(row[field]) + by} if str(row.get(field, "")).strip() else row
            for row in theirs
        ]
    # Records the reference tool creates by running: its own processes.
    # {"field": [values]} drops reference rows where the field has a value.
    excluded = 0
    excluded_ours = 0
    for field, values in ref.get("exclude_theirs", {}).items():
        wanted = {str(v).casefold() for v in values}
        kept = [row for row in theirs if str(lookup(row, field)).casefold() not in wanted]
        excluded += len(theirs) - len(kept)
        theirs = kept
    # Where the two tools look in different places by default, only what
    # both look at is compared: {"field": pattern} keeps the rows whose
    # field matches.
    for side, name in (("theirs", "include_theirs"), ("ours", "include_ours")):
        for field, pattern in ref.get(name, {}).items():
            wanted_rows = re.compile(pattern, re.IGNORECASE)
            rows = theirs if side == "theirs" else ours
            kept = [row for row in rows if wanted_rows.search(str(lookup(row, field)))]
            if side == "theirs":
                excluded += len(theirs) - len(kept)
                theirs = kept
            else:
                # Counted as the reference's are: rows left out are rows
                # not compared, whichever side they were on.
                excluded_ours += len(ours) - len(kept)
                ours = kept
    # Records Forensickle reports that the reference tool does not look for
    # (events recovered from a log that has wrapped): the same, for ours.
    for field, values in ref.get("exclude_ours", {}).items():
        wanted = {str(v).casefold() for v in values}
        kept = [row for row in ours if str(lookup(row, field)).casefold() not in wanted]
        excluded_ours += len(ours) - len(kept)
        ours = kept
    ours = explode(ours, ref.get("explode_ours"))
    theirs = explode(theirs, ref.get("explode_theirs"))
    # A tool that writes a row for each value of a key, where Forensickle
    # reports the key once: keep the first row for each key.
    if ref.get("distinct_theirs"):
        seen, kept = set(), []
        for row in theirs:
            mark = tuple(normalise(lookup(row, f), ref.get("compare", {}).get(f, "text")) for f in ref.get("key", []))
            if mark not in seen:
                seen.add(mark)
                kept.append(row)
        theirs = kept

    covered = sorted(f for f, o in fields.items() if o)
    gaps = sorted(f for f, o in fields.items() if not o)
    # Columns a tool adds about itself, such as which query produced the row.
    known = {top_level(f) for f in fields} | set(fields) | set(ref.get("ignore", []))
    unmapped = {c for row in theirs for c in row if c not in known}
    # Where a mapping reaches inside a nested column (`TokenInfo.SID`), every
    # key of that column has to be accounted for, not just the ones listed.
    # A column that holds whatever its source held (every line of a
    # report, by name) cannot be listed ahead of time: `ignore_inside`
    # names such columns.
    nested = {top_level(f) for f in fields if "." in f} - set(ref.get("ignore_inside", []))
    for row in theirs:
        for column in nested:
            if isinstance(row.get(column), dict):
                for key in row[column]:
                    name = f"{column}.{key}"
                    # Accounted for directly, or by a mapping that reaches further in.
                    if name not in known and not any(f.startswith(name + ".") for f in fields):
                        unmapped.add(name)
    unmapped = sorted(unmapped)
    declared = {name for row in ours for name in row}
    broken = sorted(f"{f} -> {o}" for f, o in fields.items()
                    if o and ours and o not in declared and top_level(o) not in declared)

    def key_of(row: dict, theirs_side: bool):
        parts = []
        for field in key_fields:
            name = field if theirs_side else fields[field]
            mode = modes.get(field, "text")
            parts.append(normalise(lookup(row, name), "text" if mode == "skip" else mode))
        return tuple(parts)

    # What Forensickle reports that this reference has no column for.
    mapped_ours = {top_level(o) for o in fields.values() if o}
    beyond = sorted(declared - mapped_ours)
    result = {
        "artifact": artifact, "reference": reference, "source": ref.get("source", ""),
        "fields": {"reference_total": len(fields), "covered": covered, "gaps": gaps,
                   "unmapped_reference_columns": unmapped, "mapped_to_missing_field": broken,
                   "beyond_reference": beyond},
        "records": None, "values": {},
    }

    if key_fields and theirs:
        if any(not fields.get(f) for f in key_fields):
            raise BadInput(f"key fields of '{artifact}'/{reference} must all be mapped")
        mine, yours = defaultdict(list), defaultdict(list)
        for row in ours:
            mine[key_of(row, False)].append(row)
        for row in theirs:
            yours[key_of(row, True)].append(row)
        # Rows with equal keys are paired in order, so repeated rows are
        # counted as many times as they occur on each side.
        pairs = [(a, b) for k in mine if k in yours for a, b in zip(mine[k], yours[k])]
        only_ours = len(ours) - len(pairs)
        only_theirs = len(theirs) - len(pairs)
        result["records"] = {
            "ours": len(ours), "theirs": len(theirs), "matched": len(pairs),
            "only_ours": only_ours, "only_theirs": only_theirs,
            "missed_fraction": only_theirs / len(theirs), "tolerance": record_tolerance,
            "sample_only_theirs": [list(k) for k in yours if k not in mine][:5],
            "excluded_theirs": excluded,
            "excluded_ours": excluded_ours,
        }
        if presence_only:
            def only_presence(row: dict) -> bool:
                return all(lookup(row, f) == v for f, v in presence_only.items())
            # Where a key has such a record and others, which of them the
            # reference's rows answer to cannot be told, so none of that
            # key's pairs are compared by value.
            unsure = {k for k, rows in mine.items() if any(only_presence(r) for r in rows)}
            held = [(a, b) for a, b in pairs if key_of(a, False) not in unsure]
            result["records"]["presence_only"] = len(pairs) - len(held)
            result["records"]["presence_only_where"] = presence_only
            pairs = held
        for field in covered:
            mode = modes.get(field, "text")
            if mode == "skip" or field in key_fields:
                continue
            compared = equal = set_aside = 0
            samples = []
            condition = conditions.get(field)
            strict_blank = blank_must_match == "all" or field in blank_must_match
            for a, b in pairs:
                theirs_value = normalise(lookup(b, field), mode)
                if theirs_value is None and not strict_blank:
                    continue  # the reference has nothing to compare against
                if condition and normalise(lookup(a, fields[condition]), "path") != normalise(lookup(b, condition), "path"):
                    set_aside += 1
                    continue
                compared += 1
                ours_value = normalise(lookup(a, fields[field]), mode)
                # Where the reference fills a column from a second place
                # when the first is empty, so does the comparison.
                if ours_value is None and field in fallbacks:
                    ours_value = normalise(lookup(a, fallbacks[field]), mode)
                if ours_value == theirs_value:
                    equal += 1
                elif len(samples) < 3:
                    samples.append({"key": list(key_of(b, True)), "ours": lookup(a, fields[field]),
                                    "theirs": lookup(b, field)})
            result["values"][field] = {"ours_field": fields[field], "mode": mode, "compared": compared,
                                       "equal": equal, "mismatches": samples}
            if field in field_tolerances:
                result["values"][field]["tolerance"] = field_tolerances[field]
            if strict_blank:
                result["values"][field]["blank_is_blank"] = True
            if condition:
                result["values"][field]["set_aside"] = set_aside
                result["values"][field]["condition"] = condition

    reasons = []
    if gaps:
        reasons.append(f"{len(gaps)} reference field(s) not reported")
    if unmapped:
        reasons.append(f"{len(unmapped)} reference column(s) missing from the mapping")
    if broken:
        reasons.append(f"{len(broken)} mapping(s) point at a field Forensickle does not emit")
    records = result["records"]
    # Once the rows only one tool looks for are set aside, neither may have
    # any left: that is nothing to compare, not a difference.
    result["nothing_to_compare"] = records is None and not ours and not theirs
    # How many of Forensickle's records were left to compare.
    result["ours_kept"] = len(ours)
    if records is None:
        reasons.append("records and values not compared (no reference data or no key)")
    else:
        if records["missed_fraction"] > record_tolerance:
            reasons.append(f"{records['only_theirs']} reference record(s) not found")
        for field, v in result["values"].items():
            allowed = field_tolerances.get(field, value_tolerance)
            if v["compared"] and (v["compared"] - v["equal"]) / v["compared"] > allowed:
                reasons.append(f"{field}: {v['compared'] - v['equal']} of {v['compared']} values differ")
    result["at_parity"] = not reasons
    result["reasons"] = reasons
    result["tolerances"] = {"records": record_tolerance, "values": value_tolerance,
                            "fields": field_tolerances}
    return result


def render(r: dict) -> str:
    f = r["fields"]
    out = [f"{r['artifact']} vs {r['reference']}" + (f" ({r['source']})" if r["source"] else ""), ""]
    out.append(f"FIELDS   {len(f['covered'])} of {f['reference_total']} reference fields covered")
    if f["gaps"]:
        out.append(f"  not reported by Forensickle: {', '.join(f['gaps'])}")
    if f["unmapped_reference_columns"]:
        out.append(f"  in the reference data but not in the mapping: {', '.join(f['unmapped_reference_columns'])}")
    if f["mapped_to_missing_field"]:
        out.append(f"  mapped to a field Forensickle does not emit: {', '.join(f['mapped_to_missing_field'])}")
    if f.get("beyond_reference"):
        out.append(f"  reported by Forensickle and not by the reference ({len(f['beyond_reference'])}): "
                   f"{', '.join(f['beyond_reference'])}")
    rec = r["records"]
    if rec is None:
        out += ["", "RECORDS  not compared", "VALUES   not compared"]
    else:
        out += ["", f"RECORDS  ours {rec['ours']}, theirs {rec['theirs']}, matched {rec['matched']}"
                    f" ({100 * (1 - rec['missed_fraction']):.1f}% of theirs)"]
        out.append(f"  only in ours {rec['only_ours']}, only in theirs {rec['only_theirs']}"
                   f" (allowed: {100 * rec['tolerance']:.1f}%)")
        if "presence_only" in rec:
            where = ", ".join(f"{f} is {json.dumps(v)}" for f, v in rec["presence_only_where"].items())
            out.append(f"  matched and their values not compared ({where}): {rec['presence_only']}")
        # Both are always said, none included: what was left out of a
        # comparison is part of what it found.
        out.append(f"  left out by the mapping before comparing: {rec.get('excluded_ours', 0)} of Forensickle's "
                   f"record(s), {rec.get('excluded_theirs', 0)} of the reference's")
        for key in rec["sample_only_theirs"]:
            out.append(f"    missing: {key}")
        out += ["", "VALUES   on matched records, where the reference has a value"]
        for field, v in r["values"].items():
            share = f"{100 * v['equal'] / v['compared']:.1f}%" if v["compared"] else "n/a"
            terms = []
            if "tolerance" in v:
                terms.append(f"allowed to differ: {100 * v['tolerance']:g}%")
            if v.get("blank_is_blank"):
                terms.append("a blank must be a blank")
            said = f"  ({'; '.join(terms)})" if terms else ""
            out.append(f"  {field:<22} -> {v['ours_field']:<16} {v['equal']:>6} of {v['compared']:<6} equal  {share}{said}")
            if v.get("set_aside"):
                out.append(f"      {v['set_aside']} not compared: {v['condition']} differs between the tools")
            for m in v["mismatches"]:
                out.append(f"      {m['key']}: ours={str(m['ours'])[:60]!r} theirs={str(m['theirs'])[:60]!r}")
    extra = len(f.get("beyond_reference") or [])
    plus = f", plus {extra} field(s) the reference does not report" if extra else ""
    out += ["", "VERDICT  " + ("AT PARITY" + plus if r["at_parity"] else "BELOW PAR")]
    out += [f"  - {reason}" for reason in r["reasons"]]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--reference", required=True, help="velociraptor or zimmerman")
    parser.add_argument("--ours", type=Path, help="a Forensickle package (.zip) or one result JSON")
    parser.add_argument("--theirs", type=Path, help="the reference tool's output: JSON, JSON lines, CSV or TSV")
    parser.add_argument("--json", type=Path, help="also write the full report here")
    args = parser.parse_args(argv)
    try:
        ours = load_ours(args.ours, args.artifact) if args.ours else []
        theirs = load_theirs(args.theirs) if args.theirs else []
        if args.theirs and not theirs:
            raise BadInput(f"{args.theirs} holds no records: the reference tool wrote nothing to it")
        if args.ours and not ours:
            raise BadInput(f"{args.ours} holds no entries for '{args.artifact}'")
        report = compare(args.artifact, args.reference, ours, theirs)
    except (BadInput, OSError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    sys.stdout.reconfigure(errors="replace")
    print(render(report))
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    return 0 if report["at_parity"] else 1


if __name__ == "__main__":
    sys.exit(main())
