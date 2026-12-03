"""Serialize a loaded chute into the deployment and image-build documents the API accepts.

No file reads, module loading or API calls happen here. Call it in the same isolated environment
that loaded the chute's module, because schema introspection evaluates the module's annotations.
"""

import inspect
import json
from typing import Any, get_type_hints

from pydantic import ConfigDict, create_model
from chutes.chute import ChutePack
from chutes.image import Image


def serialize_deployment(
    chute,
    *,
    code: str,
    filename: str,
    ref_str: str,
    public: bool = False,
    logo_id: str | None = None,
) -> dict:
    chute = chute.chute if isinstance(chute, ChutePack) else chute
    compute_type = chute.node_selector.compute_type
    return {
        "name": chute.name,
        "tagline": chute.tagline,
        "readme": chute.readme,
        "logo_id": logo_id,
        "image": (
            chute.image if isinstance(chute.image, str) else chute.image.uid_for(compute_type)
        ),
        "public": public,
        "standard_template": chute.standard_template,
        "node_selector": chute.node_selector.model_dump(),
        "filename": filename,
        "ref_str": ref_str,
        "code": code,
        "concurrency": chute.concurrency,
        "max_instances": chute.max_instances,
        "mounts": [mount.model_dump() for mount in chute.mounts],
        "scaling_threshold": chute.scaling_threshold,
        "shutdown_after_seconds": chute.shutdown_after_seconds,
        "allow_external_egress": chute.allow_external_egress,
        "encrypted_fs": chute.encrypted_fs,
        "tee": chute.tee,
        "lock_modules": chute.lock_modules,
        "revision": chute.revision,
        "cords": [
            {
                "method": cord._method,
                "path": cord.path,
                "public_api_path": cord.public_api_path,
                "public_api_method": cord._public_api_method,
                "stream": cord._stream,
                "function": cord._func.__name__,
                "input_schema": cord.input_schema,
                "output_schema": cord.output_schema,
                "output_content_type": cord.output_content_type,
                "minimal_input_schema": cord.minimal_input_schema,
                "passthrough": cord._passthrough,
            }
            for cord in chute._cords
        ],
        "jobs": [
            {
                "ssh": job.ssh is True,
                # Absent unless true, so a job without container root serializes without the key.
                **({"container_root": True} if job.container_root is True else {}),
                "mounts": [mount.model_dump() for mount in job.mounts],
                "ports": [
                    {
                        "name": port.name,
                        "port": port.port,
                        "proto": port.proto,
                        **(
                            {"target_port": port.target_port}
                            if port.target_port is not None
                            else {}
                        ),
                    }
                    for port in job.ports
                ],
                "timeout": job.timeout,
                "name": job._name,
                "upload": job.upload,
                "input_schema": job_input_schema(job),
            }
            for job in chute._jobs
        ],
    }


def job_input_schema(job) -> dict | None:
    """Describe JSON keyword arguments; the runtime injects the first Chute arg.

    Unresolvable annotations retain an explicit unknown schema. No required/type
    information is fabricated for an unsupported callable signature.
    """
    try:
        function = job._func
        parameters = list(inspect.signature(function).parameters.values())
        if not parameters:
            return None
        hints = get_type_hints(function)
        fields, extra = {}, "forbid"
        for parameter in parameters[1:]:
            if parameter.kind == inspect.Parameter.VAR_KEYWORD:
                extra = "allow"
                continue
            if parameter.kind in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.VAR_POSITIONAL,
            ) or parameter.name.startswith("_"):
                return None
            if parameter.name == "output_dir":
                # The runtime allocates this path; callers never supply it.
                continue
            fields[parameter.name] = (
                hints.get(parameter.name, Any),
                (... if parameter.default is inspect.Parameter.empty else parameter.default),
            )
        model = create_model("JobArguments", __config__=ConfigDict(extra=extra), **fields)
        schema = model.model_json_schema()
        if len(json.dumps(schema, allow_nan=False).encode()) > 65536:
            return None
        return schema
    except (AttributeError, TypeError, ValueError, NameError, RecursionError):
        return None


def serialize_image_build(chute) -> dict | None:
    """Describe a build. The worker must bound paths and reject escapes/symlinks.

    No filesystem traversal occurs here; paths are untrusted project inputs.
    """
    chute = chute.chute if isinstance(chute, ChutePack) else chute
    image = chute.image
    if isinstance(image, str):
        return None
    if not isinstance(image, Image):
        raise ValueError("Expected a Chutes Image or registered image ID")
    paths = []
    for directive in image._directives:
        for path in directive._build_context:
            if not isinstance(path, str) or not path or "\0" in path:
                raise ValueError("Invalid build context path")
            if path not in paths:
                paths.append(path)
    compute_type = chute.node_selector.compute_type
    return {
        "username": image.username,
        "name": image.name,
        "tag": image.tag,
        "readme": image.readme or "",
        "compute_type": compute_type,
        "runtime_trust": "td_native",
        "dockerfile": str(image),
        "context_paths": paths,
        "image_id": image.uid_for(compute_type),
    }
