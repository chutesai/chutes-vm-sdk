# Release receipt verification

Receipt mode verifies the platform release you selected and your private workload intent before
the SDK provisions an owner key or opens a WireGuard connection. It needs a release receipt you
approved, an intent document, the receipt public key, the offline provenance public key and an L0
publisher registry you approved separately. The L0 is the host image that launches guest VMs on
bare metal, signed by its publisher; every receipt names its L0 publication. The public platform
receipt contains no customer workload identity; the private intent supplies the expected owner,
chute or job, and the container manifest digest.

## Verifier

The verifier is [chutes-attest](https://github.com/chutesai/chutes-attest), which is not on PyPI.
Install the version the SDK pins, 0.13.0 (tag v0.13.0):

```sh
pip install git+https://github.com/chutesai/chutes-attest@deed6720e8ecb544d855cff14b1bb5fe17974a00
```

It pulls dcap-qvl 0.5.3, the version the validator pins. Before any connection, the SDK refuses a
verifier too old for the evidence it checks.

## Connect

```sh
chutes connect INSTANCE_ID \
  --receipt approved-release.json --intent expected-workload.json \
  --receipt-key receipt.pub --provenance-key provenance.pub \
  --l0-publisher-keys publisher-keys.json \
  --require-receipt
```

The same options work with `chutes ssh`, `--job`, or a direct `--host`. API discovery supplies the
connection coordinates and the provisioning capability; a receipt-only connection needs no
measurement manifest. Any receipt-specific option selects receipt mode, and incomplete inputs fail
before provisioning. A verification failure never falls back to manifest verification.

## Transparency

A receipt published under transparency mode `none` (the API default) verifies only when the
`--intent` file sets `"require_transparency": false`. For chain transparency, supply the saved
`--transparency-checkpoint checkpoint.json` and `--transparency-entries entries.json` covering the
gap. The entries file is a JSON array of the log rows; combine pages locally without omitting
intermediate indices. The verifier bounds the checkpoint input to 64 KiB and the entries to 4 MiB
and 10,000 unique indices, and rejects forks or missing links. These files cannot introduce a new
trusted signing key.

## Evidence

Receipt mode reads the agent-signed runtime statement through the validator relay of the
discovered instance, `https://YOUR_CONFIGURED_API/instances/INSTANCE_ID/evidence`; `--evidence-url`
overrides it. Account credentials are sent only to the configured HTTPS API origin, with no URL
userinfo, fragment or redirects.

A `--host` target has no discovered instance, so it needs `--evidence-url` (exit 2 without it);
the client does not read the agent's direct statement listener. It also needs `--provision-token`
(exit 2 without it, before any verification): the guest publishes the placement identifiers only to
a provisioning token, and receipt mode compares every placement payload with the verified
statement, so a status read without a token never matches. A statement whose flags report a
direct statement port verifies only under the intent allowance
`"allowed_statement_dev_flags": ["CHUTES_RUNTIME_STATEMENT_DIRECT_PORT"]`; every other statement
flag is refused. The relay's result is checked against the observed guest endpoint and your
intent; the API's success response is not a hardware verdict.

## Placement identity

Before any host key is pinned, the tunnel is opened or your SSH key is pushed, the verified
statement's placement identity (`chutes.cpu-placement.v1`: server, config, instance, deployment
model, agent and serving SPKI, generation counters) must agree, key by key, with:

- the `placement_identity` owner discovery published for a CPU placement without a placement
  binding (a placement with one, such as a GPU placement, keeps its placement-binding comparison);
- the provisioning token's server, config and generation claims;
- every placement payload the guest returns: the status read, the `/provision` answer and a status
  read with the token made before the WireGuard peer is registered.

Any difference exits 1 ("workload placement differs from the verified statement; request a fresh
connection"): a receipt verified for placement A never unlocks placement B, even under the same
agent key. Discovery also fills the intent's `config_id` and `instance_id` when you leave them
unset; an explicit value that differs exits 2.

Without a receipt (with a signed measurement manifest), a discovered CPU target is VERIFIED only
when the attested key equals the SPKI discovery published for it (`cert_spki_sha256`). That check
relies on the API's discovery answer; the placement identity check above does not.

## Serving TLS

`--serving-port PORT` (receipt mode only) also connects to the instance's serving port and requires
its TLS leaf to be the serving key the signed runtime statement names; the transcript prints the
attested serving key (SPKI sha256), `sha256(e2e_pubkey)` and the placement identity. A discovered
serving port makes `serving_tls` a required check, and that port is always the one checked: without
the option receipt mode uses it, and a `--serving-port` that differs from it exits 2 before any
connection. `--no-serving-tls` exists only for `--host` targets and prints a warning; together with
`--serving-port` (a port you name is always checked) it exits 2 before any connection.

## Results

The transcript reports the receipt and hardware trust roots separately, each as `verified`,
`partial` or `failed`, together with guest reproduction and provider dependence; a check that did
not run is shown as SKIPPED, never as PASS. A reproduced guest does not prove reproduction of the
distribution's QEMU, the firmware, NVIDIA components or Google infrastructure.

The client's "reproduced" and "hardware-qualified" results rest on the provenance key alone. On
the validator they mean that two keys of its builder-key registry signed matching build records
and that a configured capture signer signed every `hardware-captured` row. chutes-attest checks
that the records name two distinct builders whose records agree and a capture signer other than
the provenance key, but it verifies no builder signature, and the SDK passes it no capture-signer
keys.

## Google Cloud

GCP SEV-SNP verification requires your exact project, zone and numeric instance identity: in
receipt mode the intent's `gcp_identity`, in manifest mode `--gcp-identity identity.json`
(`expected_project_id`, `expected_zone`, `expected_instance_id`; optional
`expected_project_number`, `expected_instance_name`).

`--gcp-identity` is refused for GCP TDX. A GCP TDX manifest that names `gcp_tdx.identity_key_ids`
(manifest mode only) makes the SDK pass the validator-signed instance identity token from the
connection discovery. chutes-attest verifies the token under those launch key ids and binds it to
the attested key, and the SDK requires it to name the server you asked for. The token only names the
instance: chutes-attest then checks Google's provenance of it (Google's documented TDX check): the
quote's MR_OWNER, which Google's host sets, must be SHA-384 of the instance's PZID, and the quote's
PCK PPID must be a Google host in the instance's region in Google's host registry
(`storage.googleapis.com/confidential-host-registry`, unsigned, over TLS). The SDK requires that
provenance to name the same instance, and the VERIFIED line names the instance Google vouches for.

A registry that does not answer is no verdict: the SDK prints "verification could not complete"
and exits 2 (connect again). A token carries `iat` only and stops being accepted only when its key
id leaves the manifest. A `--host` target has no discovery and so no token. Without key ids the
VERIFIED line states that the instance identity is not attested; a GCP TDX guest fails
verification there (its MR_OWNER is not zero) unless the manifest's `td_identity` pins that
instance's MR_OWNER, a customer pin that is not a GCP rule.

Whenever the verifier cannot reach a verdict (for example stale Intel collateral or an unreachable
collateral service), the SDK prints "verification could not complete" and exits 2.
