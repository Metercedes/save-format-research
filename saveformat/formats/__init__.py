"""Format profiles: the container shapes observed during this research.

A profile describes structure, not secrets. Where a format encrypts its payload, the key is a
required argument supplied by whoever runs the tool against their own file. No key extracted from
a game binary is committed here, and none is needed to read the profiles or the case studies:
the interesting part of each format is its layering and its integrity scheme, both of which are
structural.

Each profile is built from :mod:`saveformat.codec` layers, so a format is a description rather
than a parser, and the encode path is the decode path reversed.
"""

from saveformat.formats.profiles import (
    PROFILES,
    Profile,
    get_profile,
    list_profiles,
)

__all__ = ["PROFILES", "Profile", "get_profile", "list_profiles"]
