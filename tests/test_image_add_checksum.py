"""The ADD directive accepts a remote source's sha256/384/512 checksum in lowercase hex."""

import pytest

from chutes.image.directive.add import ADD

URL = "https://example.com/file.tar.gz"


def test_a_hex_checksum_is_accepted():
    checksum = "sha256:" + "0123456789abcdef" * 4
    directive = ADD(URL, "/opt/file.tar.gz", checksum=checksum)
    assert f"--checksum={checksum}" in str(directive)


@pytest.mark.parametrize("checksum", ["sha256:XYZ", "md5:" + "a" * 32, "sha256:"])
def test_a_malformed_checksum_is_refused(checksum):
    with pytest.raises(AssertionError):
        ADD(URL, "/opt/file.tar.gz", checksum=checksum)
