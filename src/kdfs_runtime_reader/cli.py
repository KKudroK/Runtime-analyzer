"""Command line boundary: explicit inputs, bounded output, no target execution."""
import argparse
import json
from pathlib import Path
import sys
import tempfile
import time

from . import __version__
from .options import ReaderOptions


def ensure_output_separate(path, protected_inputs=()):
    """Reject output aliases before evidence or configuration can be replaced.

    Resolved paths cover relative spellings and symlinks. ``samefile`` also
    catches existing hard-link aliases. Permission/resolution failures propagate
    instead of silently disabling protection.
    """
    target = Path(path)
    try:
        resolved_target = target.resolve(strict=False)
        for source in protected_inputs:
            if source is None:
                continue
            source = Path(source)
            if resolved_target == source.resolve(strict=False):
                raise ValueError(f"output_aliases_input: {source}")
            try:
                if target.samefile(source):
                    raise ValueError(f"output_aliases_input: {source}")
            except FileNotFoundError:
                # A new output path is normal. An absent input fails when read.
                pass
    except RuntimeError as error:
        raise ValueError("output_path_resolution_failed") from error


def write_json(path, document, *, protected_inputs=()):
    """Write/close and atomically replace through a uniquely created temp file."""
    target = Path(path)
    ensure_output_separate(target, protected_inputs)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        # Exclusive creation avoids truncating a pre-existing predictable .tmp,
        # including a symlink or an input whose filename happens to end in .tmp.
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                         dir=target.parent, prefix=".runtime-reader-",
                                         suffix=".json.tmp", delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(document, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
        ensure_output_separate(target, protected_inputs)
        temporary.replace(target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read runtime identity and layout readiness from an offline ELF Core")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    read = commands.add_parser("analyze", help="identify engines; do not execute specialized analyzers")
    read.add_argument("--core", required=True)
    read.add_argument("--manifest")
    read.add_argument("--out", required=True)
    read.add_argument("--options", help="explicit JSON options file")
    read.add_argument("--thresholds", help="calibrated family thresholds JSON; identity rules remain unchanged")
    read.add_argument("--no-common", action="store_true")
    read.add_argument("--no-layout", action="store_true")
    args = parser.parse_args(argv)
    try:
        protected = [args.core, args.manifest, args.options, args.thresholds]
        ensure_output_separate(args.out, protected)
        settings = json.loads(Path(args.options).read_text(encoding="utf-8-sig")) if args.options else {}
        if args.thresholds:
            settings["symbol_thresholds"] = json.loads(Path(args.thresholds).read_text(encoding="utf-8-sig"))
        if args.no_common:
            settings["common_enabled"] = False
        if args.no_layout:
            settings["layout_checks"] = False
        options = ReaderOptions.from_mapping(settings)
        protected.extend([options.exact_reference_path, options.fingerprint_reference_path])
        ensure_output_separate(args.out, protected)
        from .reader import analyze
        started = time.perf_counter()
        result = analyze(args.core, args.manifest, options)
        write_json(args.out, result, protected_inputs=protected)
        print(json.dumps({"output": str(Path(args.out).resolve()), "engines": result["summary"]["families"],
                          "states": result["summary"]["states"],
                          "batch_write_complete_ms": (time.perf_counter() - started) * 1000}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, TypeError) as exc:
        print(json.dumps({"error": type(exc).__name__, "message": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
