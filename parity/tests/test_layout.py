"""The same cases as the agent's own tests of where an extracted source
goes, so that the two cannot drift apart unnoticed."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import layout  # noqa: E402


def test_an_extracted_source_has_the_path_it_had_on_the_endpoint():
    assert layout.original(r"C:\Windows\System32\config\SAM") == "sources/C/Windows/System32/config/SAM"
    assert layout.original(r"C:\Users\Sam Smith\NTUSER.DAT") == "sources/C/Users/Sam Smith/NTUSER.DAT"
    assert layout.original("/etc/hosts") == "sources/etc/hosts"
    assert layout.original("\\\\?\\C:\\$MFT") == "sources/C/$MFT"
    assert layout.original(r"\\server\share\a.txt") == "sources/UNC/server/share/a.txt"
    assert layout.original("/a/../../b") == "sources/a/_/_/b"
    assert layout.original(r"C:\a\b.txt:secret") == "sources/C/a/b.txt_secret"


def test_a_second_reading_is_to_one_side_with_its_number():
    sam = r"C:\Windows\System32\config\SAM"
    first = {"original_path": sam, "package_path": "sources/0123456789abcdef/SAM"}
    again = {"original_path": sam, "package_path": "sources_reread/made_up/0123456789abcdef/SAM"}
    third = {"original_path": sam, "package_path": "sources_reread/made_up/0123456789abcdef/SAM.2"}
    assert layout.restored(first) == "sources/C/Windows/System32/config/SAM"
    assert layout.restored(again) == "sources_reread/made_up/C/Windows/System32/config/SAM"
    assert layout.restored(third) == "sources_reread/made_up/C/Windows/System32/config/SAM.2"
