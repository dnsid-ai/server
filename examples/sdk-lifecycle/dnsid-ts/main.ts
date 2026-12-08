/**
 * Copyright 2026 Known Systems AI, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Create, verify, revoke and re-verify an agent with dnsid-ts's v2 client.
import { setTimeout as delay } from 'node:timers/promises';
import { RegistryClient, type DnsIdJWK } from '@dnsid-ai/sdk';
import { LocalKeyProvider, createNodeIdentityManagerFromEnvironment } from '@dnsid-ai/sdk/node';
import { c2spTlogEntryBytes, parsePreparedC2spTlogIssuance, signPreparedC2spTlogEvent } from '@dnsid-ai/log-c2sp-tlog/writer';

const fqdn = 'ts-agent.agents.test';

// The entity key document lives at https://registry.test, which this machine
// does not resolve, so read it from the server's port with that Host header.
async function entityKey(url: string): Promise<DnsIdJWK> {
  const u = new URL(url);
  const local = `http://127.0.0.1:8080${u.pathname}`;
  const http = await import('node:http');
  const body: string = await new Promise((resolve, reject) => http.get(local, { headers: { host: u.host } }, res => {
    let data = ''; res.on('data', c => (data += c)); res.on('end', () => resolve(data));
  }).on('error', reject));
  return JSON.parse(body).keys[0];
}

const registry = new RegistryClient({ api: 'v2', baseUrl: 'http://127.0.0.1:8080' });
const keys = await LocalKeyProvider.load('ts-agent.json', true);
const key = await keys.signingKey();

// 1. Create: register, countersign the ISSUANCE entry, submit it.
const agent = await registry.registerAgent({ domain: fqdn, name: 'TypeScript lifecycle', publicKeyJwk: key });
const pub = agent.publicationConfig!;
const ctx = { expectedFqdn: fqdn, expectedGovernanceId: pub.governanceId, entityKey: await entityKey(pub.ekUrl), operationalKey: key };
let prepared = await parsePreparedC2spTlogIssuance((await registry.prepareIssuance(fqdn)).entryBytes, ctx);
prepared = await signPreparedC2spTlogEvent(prepared, 'OperationalCountersignature', keys, ctx);
const entry = await c2spTlogEntryBytes(prepared, ctx);
let result = await registry.submitPreparedEvent(fqdn, entry, undefined, { registrationId: agent.id });
while (result.state === 'submitting') {
  await delay(1000);
  result = await registry.submitPreparedEvent(fqdn, entry, undefined, { registrationId: agent.id });
}
console.log('created:', result.state, result.logRef);

// 2. Verify, retrying while the resolver picks up the zone file.
const verifier = await createNodeIdentityManagerFromEnvironment();
let verified;
for (let i = 0; ; i++) {
  try { verified = await verifier.refreshDomain(fqdn); break; }
  catch (e) { if (i === 9) throw e; await delay(1000); }
}
console.log('verified:', verified.cachedState());

// 3. Revoke.
await registry.revokeAgent(fqdn, agent.id, 'owner_request');

// 4. Verify again: now it fails.
try {
  await verifier.refreshDomain(fqdn);
  console.log('UNEXPECTED: still verifies');
} catch (e) {
  console.log('refused:', (e as Error).message);
}
