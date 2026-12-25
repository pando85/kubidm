"""Give the workspace in the current directory the version of the stable release it leads to.

Compatibility builds need this because every pre-release is a development build: it marks its
database and repeats the domain migration at every start, a stable release does neither. Removes
the pre-release suffix (`-dev`, `-rc.N`, `-pre`) from the package version and nothing else.
"""

import pathlib
import tomllib

MANIFEST = pathlib.Path("Cargo.toml")


def package_version():
    return tomllib.loads(MANIFEST.read_text())["workspace"]["package"]["version"]


original = package_version()
stable = original.partition("-")[0]
if original != stable:
    for path in (MANIFEST, pathlib.Path("Cargo.lock")):
        path.write_text(path.read_text().replace(original, stable))
if package_version() != stable:
    raise SystemExit(f"the package version is still {package_version()}, expected {stable}")
print(f"Building {original} as {stable}")
