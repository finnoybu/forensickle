# Legacy: the Python prototype

This folder holds Forensickle's original Python prototype: a desktop app
(`app.py`, `gui/`), its PyInstaller hooks (`hooks/`) and its collectors for
Windows, macOS and Linux (`forensickle/`).

The Windows collector has been replaced by the Rust agent in `agent/`. The
macOS and Linux collectors here are still the only ones for those platforms
and stay until they are ported.

The artifact definitions are not here: they stay in the repository's
`forensickle/registry`, which the Rust agent is built from, and the package
in this folder finds them there. The app's images are the shared `images/`
folder at the top of the repository.

To run the app from this folder:

    pip install -r requirements.txt
    python app.py
