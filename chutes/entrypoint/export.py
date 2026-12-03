"""Local source export using the same serializer as normal deployment."""

import json
import os
from pathlib import Path
from typing import Optional

import typer

from chutes.deployment import serialize_deployment, serialize_image_build
from chutes.entrypoint._shared import load_chute


def export_deployment(
    chute_ref_str: str,
    output: Path = typer.Option(...),
    config_path: Optional[str] = typer.Option(None),
):
    """Load your local Chutes module and export its definition without deploying.

    Loading executes the Python module, just as `chutes build` and `deploy` do.
    """
    module, chute = load_chute(chute_ref_str, config_path=config_path, debug=False)
    source = Path(module.__file__)
    value = {
        "schema": "chutes.deployment-export.v1",
        "deployment": serialize_deployment(
            chute, code=source.read_text(), filename=source.name, ref_str=chute_ref_str
        ),
        "image_build": serialize_image_build(chute),
    }
    fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")
    typer.echo(f"Exported {output}. No image build or deployment was submitted.")
