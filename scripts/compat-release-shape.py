"""Remove only the -dev package suffix for release-shaped compatibility builds."""
import pathlib
import tomllib

manifest = pathlib.Path("Cargo.toml")
original = tomllib.loads(manifest.read_text())["workspace"]["package"]["version"]
if original.endswith("-dev"):
    stable = original.removesuffix("-dev")
    for path in (manifest, pathlib.Path("Cargo.lock")):
        path.write_text(path.read_text().replace(original, stable))
