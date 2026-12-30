#!/usr/bin/env python3
"""Build a local lab image using the pinned, unchanged official executable."""
import argparse
import pathlib
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request

URL = ("https://github.com/statping-ng/statping-ng/releases/download/"
       "v0.93.0/statping-linux-amd64.tar.gz")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="statping-ng:0.93.0")
    parser.add_argument("--binary", type=pathlib.Path, help="Existing official Linux amd64 executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="statping-ng-image-") as temp:
        directory = pathlib.Path(temp)
        binary = directory / "statping"
        if args.binary:
            shutil.copyfile(args.binary, binary)
        else:
            archive = directory / "release.tar.gz"
            print("Downloading official v0.93.0 release executable", flush=True)
            request = urllib.request.Request(URL, headers={"User-Agent": "Statping-ng-reproduction"})
            with urllib.request.urlopen(request, timeout=120) as response, archive.open("wb") as out:
                shutil.copyfileobj(response, out)
            with tarfile.open(archive, "r:gz") as bundle:
                members = [m for m in bundle.getmembers()
                           if m.isfile() and pathlib.PurePosixPath(m.name).name == "statping"]
                if len(members) != 1:
                    raise RuntimeError("Release archive does not contain one statping executable")
                with bundle.extractfile(members[0]) as src, binary.open("wb") as out:
                    shutil.copyfileobj(src, out)
        binary.chmod(0o755)
        shutil.copyfile(pathlib.Path(__file__).with_name("Dockerfile"), directory / "Dockerfile")
        subprocess.run(["docker", "build", "-t", args.image, str(directory)], check=True)
        print("Built image: " + args.image, flush=True)


if __name__ == "__main__":
    main()
