"""Pages, scripts, styles, data and drawings of real websites, the same ones every time. bench/compress.py uses them.

usage: texts.py FOLDER

It loads packages with these exact versions from the npm registry, about 30 MB, and keeps some files of each kind and size.
"""

import io
import sys
import tarfile
import urllib.request
from pathlib import Path

PACKAGES = """
admin-lte@4.10.5 gentelella@4.2.2 adminator-admin-dashboard@4.5.0 material-kit@2.0.4 html5-boilerplate@9.0.1
startbootstrap-clean-blog@6.0.9 startbootstrap-creative@7.0.7 startbootstrap-freelancer@7.0.7 startbootstrap-sb-admin@7.0.7
bootstrap@5.3.9 bulma@1.0.4 normalize.css@8.0.1 github-markdown-css@5.9.0 highlight.js@11.13.0 flag-icons@7.10.0
jquery@4.1.0 vue@3.5.48 preact@11.3.0 htmx.org@2.0.11 alpinejs@3.17.6 d3@7.9.2 leaflet@1.9.4 lodash@4.18.1
mdn-data@2.39.0 world-atlas@2.0.2 caniuse-db@1.0.30001835
""".split()
KINDS = ("html", "css", "js", "json", "svg")
# From this size to that one, at most so many of each kind.
SIZES = ((1000, 4000, 6), (4000, 16000, 8), (16000, 64000, 8), (64000, 256000, 5), (256000, 1200000, 2))


def load(package: str) -> dict[str, bytes]:
    name, _, version = package.rpartition("@")
    with urllib.request.urlopen(f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz") as answer:
        archive = tarfile.open(fileobj=io.BytesIO(answer.read()))
    files = (member for member in archive if member.isfile() and member.name.rpartition(".")[2] in KINDS)
    return {f"{package}/{member.name}": archive.extractfile(member).read() for member in files}


def main() -> None:
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    texts = {}
    for package in PACKAGES:
        # A text that is in two packages counts once.
        texts.update({text: name for name, text in load(package).items() if text not in texts})
    for kind in KINDS:
        for low, high, most in SIZES:
            some = sorted((name, text) for text, name in texts.items() if name.endswith("." + kind) and low <= len(text) < high)
            # Evenly from the whole list, so that not all come from one package.
            for number in range(min(most, len(some))):
                name, text = some[number * len(some) // min(most, len(some))]
                (folder / f"{kind}-{low // 1000}k-{number}.{kind}").write_bytes(text)
                print(f"{len(text):>9,}  {name}")


main()
