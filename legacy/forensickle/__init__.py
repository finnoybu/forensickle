"""The Python prototype's collectors.

The artifact definitions stay in the repository's own forensickle/registry,
which the Rust agent is built from. Looking there as well for what is not
here lets `forensickle.registry` be imported from this folder.
"""
import os

__path__.append(os.path.join(os.path.dirname(__file__), "..", "..", "forensickle"))
