# Copyright 2026 Known Systems AI, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Create, verify, revoke and re-verify an agent with dnsid-py's v2 client."""

import json
import time

import httpx
from dnsid import (
    JWK,
    AgentRegistrationInput,
    LocalKeyProvider,
    RegistryClient,
    identity_manager_from_environment,
)
from dnsid.c2sp_tlog import (
    C2spSignerRole,
    C2spVerificationContext,
    entry_bytes,
    parse_prepared_issuance,
    sign_prepared_event,
)
from dnsid.enums import RegistryRevocationReason
from dnsid.exceptions import VerificationError

FQDN = "py-agent.agents.test"


def entity_key(url: str) -> JWK:
    # The entity key document lives at https://registry.test, which this machine
    # does not resolve, so read it from the server's port with that Host header.
    u = httpx.URL(url)
    r = httpx.get(
        u.copy_with(scheme="http", host="127.0.0.1", port=8080),
        headers={"Host": u.host},
    )
    r.raise_for_status()
    return JWK.from_dict(json.loads(r.content)["keys"][0])


registry = RegistryClient("http://127.0.0.1:8080", api="v2")
keys = LocalKeyProvider.load("py-agent.json", create_if_missing=True)
key = keys.signing_key()
ikey = f"issuance-{key.kid}"  # required by the SDK, though v2 sends none

# 1. Create: register, countersign the ISSUANCE entry, submit it.
agent = registry.register_agent(
    AgentRegistrationInput(domain=FQDN, name="Python lifecycle", public_key_jwk=key)
)
pub = agent.publication_config
assert pub is not None  # v2 registrations are always registry-managed
ctx = C2spVerificationContext(
    fqdn=FQDN,
    gi=pub.governance_id,
    entity_key=entity_key(pub.ek_url),
    operational_key=key,
)
prepared = parse_prepared_issuance(
    registry.prepare_issuance(FQDN, ikey).entry_bytes, ctx
)
prepared = sign_prepared_event(
    prepared, C2spSignerRole.OPERATIONAL_COUNTERSIGNATURE, keys, ctx
)
entry = entry_bytes(prepared, ctx)
result = registry.submit_prepared_event(FQDN, entry, ikey)
while not result.accepted:
    time.sleep(1)
    result = registry.submit_prepared_event(FQDN, entry, ikey)
print("created:", result.log_ref)

# 2. Verify, retrying while the resolver picks up the zone file.
verifier = identity_manager_from_environment()
for _ in range(9):
    try:
        verifier.refresh_domain(FQDN)
        break
    except VerificationError:
        time.sleep(1)
verified = verifier.refresh_domain(FQDN)  # the last try raises if it still fails
print("verified:", verified.cached_state())

# 3. Revoke.
registry.revoke_agent(FQDN, agent.id, RegistryRevocationReason.OWNER_REQUEST)

# 4. Verify again: now it fails.
try:
    verifier.refresh_domain(FQDN)
    print("UNEXPECTED: still verifies")
except VerificationError as e:
    if e.transient:
        raise
    print("refused:", e)
