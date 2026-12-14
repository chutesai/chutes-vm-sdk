import os
import sys
from setuptools import setup, find_packages

# A fixed long description, so a README edit does not change the wheels.
LONG_DESCRIPTION = (
    "The Chutes SDK and command line for vms.chutes.ai: chutes, jobs, endpoints and confidential VMs,"
    " and the checks that verify what runs them. Source and documentation:"
    " https://github.com/chutesai/chutes-vm-sdk"
)

here = os.path.abspath(os.path.dirname(__file__))
sys.path.append(os.path.join(here, "chutes"))
import _version  # noqa

# The release label (PEP 440 local version). chutes/_version.py keeps the base version, which the
# Chutes validator compares with its minimum SDK version.
LOCAL_LABEL = "vms.10"
version = f"{_version.version}+{LOCAL_LABEL}"

setup(
    name="chutes",
    version=version,
    description="Chutes development kit and CLI.",
    long_description=LONG_DESCRIPTION,
    long_description_content_type="text/plain",
    url="https://github.com/chutesai/chutes-vm-sdk",
    author="Chutes",
    author_email="support@chutes.ai",
    license_expression="LicenseRef-PolyForm-Shield-1.0.0",
    license_files=["LICENSE", "NOTICE"],
    packages=find_packages(),
    include_package_data=False,
    package_data={
        "chutes.entrypoint": [
            "*.tcss",
            "*-publisher.pem",
            "*-receipt-anchors.json",
            "*-validator-ca.pem",
            "runtime_bundle_pins.json",
            # The BIP-39 English word list owner_phrase reads (its sha256 is pinned in the code).
            "bip39_english.txt",
            # vms docs: the docs pages and the skill, with their index.
            "vms_docs/*.md",
            "vms_docs/index.json",
        ],
    },
    install_requires=[
        "aiohttp[speedups]>=3.10,<4",
        "backoff>=2.2,<3",
        "requests>=2.32",
        "loguru>=0.7.2",
        "fastapi>=0.110",
        "uvicorn>=0.32.0,<0.39",
        "hypercorn[h2]>=0.16,<0.18",
        "pydantic>=2.9,<3",
        "orjson>=3.10",
        "setuptools>=0.75",
        "async-substrate-interface>=2.0.0",
        "bittensor-wallet>=4.0.1",
        "rich>=13.0.0",
        "typer>=0.12.5",
        "prometheus-client>=0.21.0",
        "cryptography",
        "psutil",
        "pyjwt>=2.10.1",
        "netifaces-plus>=0.12.3",
        "pyudev",
        "aiofiles>=23",
        "semver",
        "huggingface_hub",
        "hf_transfer",
        "setproctitle",
        "textual>=1.0.0",
        "python-socketio[asyncio_client]>=5.10",
        "rbcl>=1.0.0",
        "pybase64>=1.4",
        # The ML-KEM-768 end-to-end encryption uses pqcrypto 0.x's generate_keypair/encrypt/
        # decrypt API, which pqcrypto 1.0 renamed to keygen/encaps/decaps.
        "pqcrypto>=0.4,<1",
    ],
    extras_require={
        "dev": ["black", "flake8", "wheel", "pytest", "pytest-asyncio"],
        # vms mcp: the official MCP Python SDK (the client's archives and bundle install it).
        "mcp": ["mcp==2.3.0"],
    },
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "Operating System :: POSIX :: Linux",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
    ],
    entry_points={
        "console_scripts": [
            "chutes=chutes.cli:app",
            # The vms.chutes.ai command name; `chutes` stays for current users.
            "vms=chutes.cli:app",
        ],
    },
)
