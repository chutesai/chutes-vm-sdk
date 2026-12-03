CHUTES_DIR = ".chutes"

HOTKEY_HEADER = "X-Chutes-Hotkey"
SIGNATURE_HEADER = "X-Chutes-Signature"
NONCE_HEADER = "X-Chutes-Nonce"
# Request-signature format version. "2" binds HTTP method + path into the signed message and makes
# the nonce single-use server-side; absent or "1" means the v1 format.
SIG_VERSION_HEADER = "X-Chutes-Sig-Version"
SIG_VERSION_V2 = "2"
# "3" is the instance-bound validator->instance profile: the signed message also carries
# the SPKI sha256 of THIS chute's served workload leaf, so headers captured on one instance never
# authenticate on another instance of the same miner/validator. Required in TD-native mode.
SIG_VERSION_V3 = "3"
AUTHORIZATION_HEADER = "Authorization"
USER_ID_HEADER = "X-Chutes-UserID"
CHUTEID_HEADER = "X-Chutes-ChuteID"
FUNCTION_HEADER = "X-Chutes-Function"
