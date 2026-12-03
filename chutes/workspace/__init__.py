"""Workspace persistence for Deploy jobs.

A job whose arguments carry ``_workspace`` (the website's binding) and whose launch answer carries
``workspace`` (the validator's release of the workspace's escrowed key and this run's token)
restores the workspace's last saved ``/app/workspace`` before user code runs, saves it while the job
runs and once more when the job stops or ends. The data is encrypted at rest; Chutes holds the key
(Chutes-managed custody, ``chutes_escrow``).

Nothing is imported here, so a job without a workspace never loads the submodules.
"""

BINDING_KEY = "_workspace"
RELEASE_KEY = "_workspace_release"
# What run.py hands the job instead of a release when the launch is restricted
# (its input arrives after the egress seal); the job then fails closed.
RESTRICTED_LAUNCH = "restricted_launch"
