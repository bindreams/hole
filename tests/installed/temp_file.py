"""One step with a file in the caller's own temp folder, for a case that has another account take it:

temp_file.py make <content>      prints the new file's path
temp_file.py read <file>         prints what it holds
temp_file.py delete <file>...    one that is not there is no error
"""

import sys
import tempfile
from pathlib import Path


def main(*args: str) -> bytes:
    match args:
        case ("make", content):
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as file:
                file.write(content)
            return file.name.encode()
        case ("read", file):
            return Path(file).read_bytes()
        case ("delete", *files):
            for file in files:
                Path(file).unlink(missing_ok=True)
            return b""
    sys.exit(f"not a step: {args}")


if __name__ == "__main__":
    # UTF-8, whatever the console's code page.
    sys.stdout.buffer.write(main(*sys.argv[1:]))
