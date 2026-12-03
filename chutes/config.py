from functools import lru_cache
import os
from loguru import logger
from pathlib import Path
from configparser import ConfigParser, NoSectionError, NoOptionError
from chutes.constants import CHUTES_DIR
from chutes.exception import AuthenticationRequired, NotConfigured
from dataclasses import dataclass

CONFIG_PATH = os.getenv("CHUTES_CONFIG_PATH") or os.path.join(Path.home(), CHUTES_DIR, "config.ini")
ALLOW_MISSING = os.getenv("CHUTES_ALLOW_MISSING", "false").lower() == "true"


# Have a class for config to prevent errors at import time.
@dataclass
class AuthConfig:
    user_id: str | None
    username: str | None
    hotkey_seed: str | None
    hotkey_name: str | None
    hotkey_ss58address: str | None


@dataclass
class GenericConfig:
    api_base_url: str
    # Optional path to a CA PEM the validator's https/wss identity chains to. Set it (CHUTES_API_CA
    # env or [api] ca in config.ini) when the validator uses a private/self-signed CA, so the SDK's
    # API calls verify TLS instead of failing with CERTIFICATE_VERIFY_FAILED. None = system trust.
    api_ca: str | None = None


@dataclass
class Config:
    auth: AuthConfig
    generic: GenericConfig


_config = None


@lru_cache
def get_generic_config() -> GenericConfig:
    api_base_url = os.getenv("CHUTES_API_URL", "https://api.chutes.ai")
    return GenericConfig(api_base_url=api_base_url, api_ca=os.getenv("CHUTES_API_CA") or None)


def get_config() -> Config:
    global _config
    if _config is None:
        raw_config = ConfigParser()
        auth_config = AuthConfig(
            user_id=None,
            username=None,
            hotkey_seed=None,
            hotkey_name=None,
            hotkey_ss58address=None,
        )
        if not os.path.exists(CONFIG_PATH):
            os.makedirs(os.path.dirname(os.path.abspath(CONFIG_PATH)), exist_ok=True)
            if not ALLOW_MISSING:
                raise NotConfigured(
                    f"Please set either populate {CONFIG_PATH} or set CHUTES_CONFIG_PATH to alternative/valid config path!"
                )
        else:
            logger.info(f"Loading chutes config from {CONFIG_PATH}...")
            raw_config.read(CONFIG_PATH)

            try:
                auth_config = AuthConfig(
                    user_id=raw_config.get("auth", "user_id"),
                    username=raw_config.get("auth", "username"),
                    hotkey_seed=raw_config.get("auth", "hotkey_seed"),
                    hotkey_name=raw_config.get("auth", "hotkey_name"),
                    hotkey_ss58address=raw_config.get("auth", "hotkey_ss58address"),
                )

            except (NoSectionError, NoOptionError):
                if not ALLOW_MISSING:
                    raise AuthenticationRequired(
                        f"Please ensure you have an [auth] section defined in {CONFIG_PATH} with 'hotkey_seed', 'hotkey_name', and 'hotkey_ss58address' values"
                    )

        api_base_url = None
        try:
            api_base_url = raw_config.get("api", "base_url")
        except (NoSectionError, NoOptionError):
            pass
        if not api_base_url:
            api_base_url = os.getenv("CHUTES_API_URL", "https://api.chutes.ai")
        api_ca = None
        try:
            api_ca = raw_config.get("api", "ca")
        except (NoSectionError, NoOptionError):
            pass
        if not api_ca:
            api_ca = os.getenv("CHUTES_API_CA") or None
        generic_config = GenericConfig(api_base_url=api_base_url, api_ca=api_ca)
        logger.debug(f"Configured chutes: with api_base_url={api_base_url} api_ca={api_ca}")
        _config = Config(auth=auth_config, generic=generic_config)
    return _config
