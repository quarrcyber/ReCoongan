"""Discover wordlists independently of the caller's working directory."""

from dataclasses import dataclass
from pathlib import Path

from .cli import ask, path_value


TOOL_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class WordlistFile:
    path: Path
    relative_name: str
    size_bytes: int
    entries: int

    @property
    def label(self) -> str:
        size = (f"{self.size_bytes / 1048576:.1f} MB" if self.size_bytes >= 1048576
                else f"{self.size_bytes / 1024:.1f} KB")
        return f"{self.relative_name} ({size}, {self.entries:,} entries)"


def discover_wordlists(root: Path | None = None) -> list[WordlistFile]:
    """List every readable, nonempty UTF-8 text file, including nested files.

    Entries are nonblank, noncomment lines; the scanner later normalizes,
    deduplicates and applies its existing 50,000-entry limit.
    """
    folder = (root or TOOL_ROOT) / "wordlist-congan"
    inventory = []
    if not folder.is_dir():
        return inventory
    for path in sorted(folder.rglob("*")):
        try:
            if not path.is_file() or path.is_symlink():
                continue
            count = 0
            with path.open(encoding="utf-8-sig") as stream:
                for line in stream:
                    if "\x00" in line:
                        raise ValueError("Binary file")
                    if line.strip() and not line.lstrip().startswith("#"):
                        count += 1
            if count:
                inventory.append(WordlistFile(path.resolve(), path.relative_to(folder).as_posix(),
                                              path.stat().st_size, count))
        except (OSError, UnicodeError, ValueError):
            continue
    return inventory


def resolve_local_file(value: str, *, root: Path | None = None, cwd: Path | None = None) -> Path:
    if not value.strip():
        raise ValueError("Enter a file path.")
    path = path_value(value)
    candidates = [path] if path.is_absolute() else [(cwd or Path.cwd()) / path, (root or TOOL_ROOT) / path]
    for candidate in candidates:
        if candidate.is_file():
            with candidate.open("rb") as stream:
                stream.read(1)
            return candidate.resolve()
    raise ValueError("File not found. Checked: " + ", ".join(str(p) for p in candidates))


def auto_wordlist(root: Path | None = None) -> Path | None:
    """Prefer the general-purpose list; None selects the scanner's embedded list."""
    inventory = discover_wordlists(root)
    preferred = next((item for item in inventory if item.relative_name == "wordlist.txt"), None)
    return (preferred or inventory[0]).path if inventory else None


def pick_wordlist(console, *, root: Path | None = None) -> Path | None:
    import questionary

    while True:
        source = ask(questionary.select("Choose a wordlist source:", choices=[
            questionary.Choice("Use built-in wordlist (wordlist-congan/)", "builtin"),
            questionary.Choice("Use custom wordlist (local path or sibling file)", "custom"),
            questionary.Choice("Skip active wordlist scan", "skip"),
        ]))
        if source == "skip":
            return None
        if source == "builtin":
            inventory = discover_wordlists(root)
            if not inventory:
                console.print("No readable wordlists found in wordlist-congan/. Choose a custom file or skip.")
                continue
            selected = ask(questionary.select("Select a built-in wordlist:", choices=[
                *[questionary.Choice(item.label, item.path) for item in inventory],
                questionary.Choice("Back", "__back__"),
            ]))
            # A sentinel avoids confusing Back with questionary cancellation.
            if selected == "__back__":
                continue
            return selected
        value = ask(questionary.path("Wordlist path (leave empty to go back):"))
        if not value.strip():
            continue
        try:
            return resolve_local_file(value, root=root)
        except (OSError, ValueError) as exc:
            console.print(str(exc), markup=False)
