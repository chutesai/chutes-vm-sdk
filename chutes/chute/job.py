"""
Jobs (or server rentals, or anything really that isn't an API).
"""

import os
import glob
import time
import asyncio
import traceback
import tempfile
import inspect
import backoff
import aiohttp
from pydantic import BaseModel, Field, field_validator, constr
from typing import Optional, Any, Literal
from loguru import logger
import chutes.metrics as metrics
from chutes.chute.base import Chute


def _permanent_job_response(exc: Exception) -> bool:
    return (
        isinstance(exc, aiohttp.ClientResponseError)
        and 400 <= exc.status < 500
        and exc.status not in (408, 429)
    )


class Port(BaseModel):
    name: str = constr(pattern=r"^[a-z]+[0-9]*$")
    port: int = Field(description="Numeric port number")
    target_port: Optional[int] = Field(default=None, ge=1, le=65535)
    # The guest publishes udp as UDP and tcp/http as TCP, so the value must be one of these.
    proto: Literal["tcp", "udp", "http"] = "tcp"

    @field_validator("target_port")
    def validate_target_port(cls, value):
        if value in {2202, 8001, 8002}:
            raise ValueError("Target port is reserved by the managed runtime")
        return value

    @field_validator("port")
    def validate_port(cls, v):
        if v == 2202 or (8001 < v <= 65535):
            return v
        raise ValueError("Port must be 2202 or in range 8002-65535")


# Job arguments that belong to the runtime and never reach the job's callable: the scratch disk,
# private mounts, container volumes (container rental: ``[{volume_id, path, mode}]``, attached by the
# platform before the container starts), the job-run SSH key and the output directory (passed only
# when the callable asks for it).
RUNTIME_ARGUMENTS = frozenset({"_disk_gb", "_mounts", "_volumes", "_ssh_public_key", "output_dir"})


class Job:
    def __init__(
        self,
        app: Chute,
        ports: list[Port] = [],
        timeout: Optional[int] = None,
        upload: Optional[bool] = True,
        ssh: Optional[bool] = False,
        mounts: list | None = None,
        container_root: bool = False,
    ):
        from chutes.util.private_mounts import validate_mounts
        # Root inside the job's container, through a user namespace the guest agent sets up (the
        # validator accepts it only for a CPU TEE job). False runs the job as user chutes, UID 1000.
        if type(container_root) is not bool:
            raise TypeError("container_root must be True or False")
        self._container_root = container_root
        self.mounts = validate_mounts(mounts if mounts is not None else [mount.model_dump() for mount in app.mounts])
        self._app = app
        self._timeout = None
        self._ports = None
        self._name = None
        self._ssh = ssh
        self.timeout = timeout
        self.ports = ports
        self._upload = upload
        self.cancel_event = asyncio.Event()
        # An async callable the runtime may set (the job's sshd start). A workspace job awaits it
        # after the restore and before user code starts, so user code that never yields cannot
        # hold it back; a job without a workspace never calls it.
        self.on_workspace_ready = None

    @property
    def name(self):
        return self._name

    @property
    def timeout(self):
        return self._timeout

    @property
    def ssh(self):
        return self._ssh

    @property
    def container_root(self) -> bool:
        return self._container_root

    @timeout.setter
    def timeout(self, value: int):
        """
        Allow the timeout to be None (e.g. for server rental), or up to one day.
        """
        assert value is None or (isinstance(value, int) and 30 <= value <= 24 * 60 * 60)
        self._timeout = value

    @property
    def ports(self):
        if self._ssh:
            return (self._ports or []) + [Port(name="ssh", port=2202, proto="tcp")]
        return self._ports

    @ports.setter
    def ports(self, ports: list[Port] = []):
        """
        Validate the ports: no duplicates; each 2202 or 8002-65535, TCP, UDP or HTTP.
        """
        self._ports = []
        assert isinstance(ports, (list, None))
        if not ports:
            return
        validated = []
        for port in ports:
            assert isinstance(port, (Port, dict))
            validated.append(Port(**port) if isinstance(port, dict) else port)
        if len(set([p.port for p in validated])) != len(validated):
            raise ValueError(f"Duplicate port found: {validated}")
        self._ports = validated

    @property
    def upload(self):
        return bool(self._upload)

    async def _upload_job_file(
        self, full_path: str, relative_filename: str, signed_url: str
    ) -> None:
        from chutes.entrypoint._shared import validator_session

        # Admission can stay busy behind a large upload for many minutes: one deadline bounds all
        # retries, instead of a retry count or aiohttp's 5-minute default per file.
        deadline = time.monotonic() + 24 * 60 * 60
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Job output upload retry deadline expired")
            try:
                async with validator_session(raise_for_status=True) as session:
                    with open(full_path, "rb") as f:
                        data = aiohttp.FormData()
                        data.add_field("file", f, filename=os.path.basename(full_path))
                        data.add_field("path", relative_filename)
                        async with session.put(signed_url, data=data,
                                timeout=aiohttp.ClientTimeout(total=remaining, sock_connect=30, sock_read=300)) as resp:
                            await resp.read()
                            logger.success(f"Uploaded job output file: {relative_filename}")
                            return
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
                if _permanent_job_response(exc):
                    raise
                retry_after = (getattr(exc, "headers", None) or {}).get("Retry-After", "10")
                delay = min(60, max(1, int(retry_after))) if retry_after.isdigit() else 10
                await asyncio.sleep(min(delay, max(0, deadline - time.monotonic())))

    @backoff.on_exception(
        backoff.constant,
        Exception,
        giveup=_permanent_job_response,
        jitter=None,
        interval=10,
        max_tries=7,
    )
    async def _update_job_status(
        self, job_status_url: str, job_data: dict, final_result: Any
    ) -> dict:
        """Notify the validator that the job completed (or failed), over the validator session."""
        from chutes.entrypoint._shared import validator_session

        async with validator_session(raise_for_status=True) as session:
            async with session.post(job_status_url, json=final_result) as resp:
                return await resp.json()

    @backoff.on_exception(
        backoff.constant,
        Exception,
        giveup=_permanent_job_response,
        jitter=None,
        interval=10,
        max_tries=7,
    )
    async def _mark_job_complete(self, job_status_url: str) -> dict:
        """Finalize the job over the validator session."""
        from chutes.entrypoint._shared import validator_session

        async with validator_session(raise_for_status=True) as session:
            async with session.put(job_status_url, json={"status": "done"}) as resp:
                return await resp.json()

    async def run(self, job_status_url: str = None, **job_data):
        """Run the job: user code, output uploads, cancellation.

        A job whose arguments carry ``_workspace`` (or whose launch answer gave
        ``_workspace_release``) restores its workspace before user code and saves it while it runs
        and when it stops or ends (``chutes.workspace``); neither key reaches user code.
        """
        if "_workspace" not in job_data and "_workspace_release" not in job_data:
            return await self._run(job_status_url, None, job_data)
        from chutes.workspace.session import JobWorkspace

        workspace = JobWorkspace.pop(job_data, self.cancel_event)
        try:
            return await self._run(job_status_url, workspace, job_data)
        finally:
            workspace.close()

    async def _run(self, job_status_url, workspace, job_data):
        tempdir = tempfile.mkdtemp()
        job_data["output_dir"] = tempdir
        os.environ["TMPDIR"] = tempdir

        started_at = time.time()
        metrics.last_request_timestamp.labels(
            chute_id=self._app.uid, function=self._func.__name__
        ).set_to_current_time()

        async def invoke_user_job():
            # Disk, mount, volume and SSH declarations belong to the runtime, not the user's
            # callable; any other unknown argument still raises as usual.
            arguments = {key: value for key, value in job_data.items()
                         if key not in RUNTIME_ARGUMENTS}
            parameters = inspect.signature(self._func).parameters
            output = parameters.get("output_dir")
            if (output and output.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                                            inspect.Parameter.KEYWORD_ONLY)) or any(
                parameter.kind == inspect.Parameter.VAR_KEYWORD
                for parameter in parameters.values()
            ):
                arguments["output_dir"] = tempdir
            return await self._func(self._app, **arguments)

        # Invoke inside the task so argument-binding failures use the same
        # terminal status/upload finalization path as exceptions in user code.
        if workspace is not None and not await workspace.prepare():
            # The workspace cannot be used: user code never runs, and the job ends
            # with the fixed detail workspace_<code>.
            job_task = asyncio.create_task(workspace.refused())
        elif workspace is not None and self.cancel_event.is_set():
            # A Stop during the restore: user code never starts; the cancellation below follows.
            job_task = asyncio.create_task(self.cancel_event.wait())
        else:
            if workspace is not None:
                workspace.start()
                if self.on_workspace_ready is not None:
                    await self.on_workspace_ready()
            job_task = asyncio.create_task(invoke_user_job())

        async def wait_for_cancel():
            await self.cancel_event.wait()

        cancel_task = asyncio.create_task(wait_for_cancel())
        done, pending = await asyncio.wait(
            [job_task, cancel_task],
            timeout=self._timeout,
            return_when=asyncio.FIRST_COMPLETED,
        )

        if self.cancel_event.is_set():
            logger.warning("Job cancelled via external signal.")
            if workspace is not None:
                # Stop: one final save, bounded, then the cancellation.
                await workspace.final(workspace.STOP_SECONDS)
            for task in pending:
                task.cancel()
            for task in done:
                task.cancel()
            raise asyncio.CancelledError("Job was externally cancelled.")

        if job_task not in done:
            logger.error(f"Job timed out after {self._timeout} seconds.")
            if workspace is not None:
                await workspace.final(workspace.END_SECONDS)
            job_task.cancel()
            raise asyncio.TimeoutError(
                f"Job [{self._func.__name__}] timed out after {self._timeout} seconds."
            )

        upload_required = False
        final_result = None
        try:
            final_result = {
                "status": "complete",
                "result": job_task.result(),
            }
            logger.success(f"Job [{self._func.__name__}] finished successfully.")
            upload_required = True
        except asyncio.CancelledError:
            logger.error("Job was cancelled.")
            final_result = {
                "status": "cancelled",
                "detail": "Job was cancelled.",
            }
        except Exception as exc:
            final_result = {
                "status": "error",
                "detail": f"Job failed: {exc}\n{traceback.format_exc()}",
            }
            if workspace is not None and workspace.failure is not None:
                # Only the fixed code: never a key, token, URL or trace.
                final_result["detail"] = workspace.failure
            logger.error(final_result["detail"])

        if workspace is not None:
            # Job end: one final save if anything changed, before the terminal status.
            await workspace.final(workspace.END_SECONDS)

        if job_status_url:
            output_filenames = []
            files_to_upload = {}

            if self.upload and upload_required:
                output_files = [
                    p
                    for p in glob.glob(os.path.join(tempdir, "**"), recursive=True)
                    if os.path.isfile(p)
                ]
                for full_path in output_files:
                    relative_path = os.path.relpath(full_path, tempdir)
                    output_filenames.append(relative_path)
                    files_to_upload[relative_path] = full_path

            log_files = [
                path
                for path in ["/tmp/_chute.log"] + [f"/tmp/_chute.log.{i}" for i in range(1, 5)]
                if os.path.exists(path)
            ]
            for log_path in log_files:
                # Log files live outside tempdir: they are named by their basename.
                basename = os.path.basename(log_path)
                output_filenames.append(basename)
                files_to_upload[basename] = log_path

            final_result["output_filenames"] = output_filenames

            upload_cfg = await self._update_job_status(job_status_url, job_data, final_result)
            if upload_cfg.get("output_storage_urls"):
                sem = asyncio.Semaphore(8)

                async def _wrapped_upload(relative_filename: str, full_path: str, url: str):
                    async with sem:
                        await self._upload_job_file(full_path, relative_filename, url)

                upload_results = await asyncio.gather(
                    *[
                        _wrapped_upload(
                            relative_filename,
                            files_to_upload[relative_filename],
                            upload_url,
                        )
                        for relative_filename, upload_url in upload_cfg[
                            "output_storage_urls"
                        ].items()
                        if relative_filename in files_to_upload
                    ],
                    return_exceptions=True,
                )
                for result in upload_results:
                    if isinstance(result, asyncio.CancelledError):
                        raise result
                failed_uploads = sum(isinstance(result, Exception) for result in upload_results)
                if failed_uploads:
                    logger.error(f"{failed_uploads} job output uploads failed; finalizing the recorded manifest")
                    final_result["status"] = "partial_failure"
                else:
                    logger.success("Uploaded all output files, job complete!")

            # Finalize after every upload settles: the validator records missing or failed
            # entries as partial_failure instead of waiting for files after a permanent 4xx.
            await self._mark_job_complete(job_status_url)

            elapsed = time.time() - started_at
            status = 700 if final_result["status"] == "complete" else 750
            metrics.total_requests.labels(
                chute_id=self._app.uid, function=self._func.__name__, status=status
            ).inc()
            metrics.request_duration.labels(
                chute_id=self._app.uid, function=self._func.__name__, status=status
            ).observe(elapsed)

        return final_result

    def __call__(self, func):
        """
        Decorator: register ``func`` as this job's callable.
        """
        self._func = func
        self._name = func.__name__
        return self
