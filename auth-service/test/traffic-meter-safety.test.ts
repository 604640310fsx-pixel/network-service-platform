import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { initializeDatabase } from '../src/db.js';
import { runTrafficPollTick } from '../src/traffic/traffic-poller.js';
import { addTrafficAccountTopup, createXuiNode, ensureOrRotateTrafficAccountSubToken, fetchTrafficBindingShareLinks, listTrafficAccounts, resetTrafficAccountCycle, setTrafficAccountManualEnable, updateTrafficControlSettings } from '../src/traffic/traffic-service.js';
import { insertAuthenticationUser } from './auth/helpers.js';
import { TOKEN_KEYRING } from './payment/helpers.js';

import type { XuiRemoteClient } from "../src/traffic/xui-client.js";
import { createRouterFixture } from "./support/router-topology-fixture.js";

test("verified silence, uncertain rollover accounting and all-leg disable readback", async () => {
  const directory = mkdtempSync(join(tmpdir(), "nsp-meter-safety-test-"));
  const databasePath = join(directory, "synthetic.sqlite");
  let db = initializeDatabase(databasePath);
  const GiB = 1024 ** 3;
  const epoch = Date.parse('2026-12-13T00:00:00+08:00');
  let offset = -15;
  const now = () => new Date(epoch + offset * 1000);
  const at = (second: number) => new Date(epoch + second * 1000).toISOString();
  const adminId = insertAuthenticationUser(db, { email:'test-admin@example.invalid', passwordHash:'inert', role:'admin', status:'active' });
  type MutableRemote = { -readonly [Key in keyof XuiRemoteClient]: XuiRemoteClient[Key] };
  const remotes = new Map<string, MutableRemote[]>();
  let physicalResets = 0;
  const disableAttempts: string[] = [];
  const notices: string[] = [];
  const enableAttempts: string[] = [];
  let beforeDisable: ((email: string) => Promise<void>) | undefined;
  let acknowledgeWithoutEnabling: string | null = null;
  let refuseEnable: string | null = null;
  let cancelRenewalOnEnable: (() => void) | undefined;
  let beforeEnable: ((email: string) => Promise<void>) | undefined;
  let hideEnabledReadback: string | null = null;
  const options: import('../src/traffic/traffic-service.js').TrafficServiceRuntimeOptions = {
    get database() { return db; }, encKeyring:TOKEN_KEYRING, now, enablePeriodicExitProbe:false,
    xuiClient:{
      ...createRouterFixture().xuiClient,
      async listInbounds(auth) {
        const clients = remotes.get(auth.baseUrl);
        assert.ok(clients, 'only synthetic nodes are registered');
        return [{id:1,port:8443,protocol:'vless' as const,remark:'Fixture',enabled:true,defaultFlow:"",requiresRoutingConfirm:false,clients:structuredClone(clients.filter((client) =>
          client.clientEmail !== hideEnabledReadback || !client.enabled))}];
      },
      async bulkSetEnable(auth, emails, enabled) {
        const clients = remotes.get(auth.baseUrl);
        assert.ok(clients);
        for (const email of emails) {
          (enabled ? enableAttempts : disableAttempts).push(email);
          if (!enabled) await beforeDisable?.(email);
          if (enabled) {
            cancelRenewalOnEnable?.();
            await beforeEnable?.(email);
          }
          if (enabled && email === refuseEnable) throw new Error("synthetic enable refusal");
          if (enabled && email === acknowledgeWithoutEnabling) continue;
          if (!enabled && email === 'partial-fail') throw new Error('synthetic rejection before write');
          const client = clients.find(c => c.clientEmail === email);
          assert.ok(client);
          client.enabled = enabled;
        }
      },
      async resetClientTraffic(auth, email) {
        physicalResets++;
        const client = remotes.get(auth.baseUrl)?.find((remote) => remote.clientEmail === email);
        assert.ok(client);
        if (email === "exact-boundary") throw new Error("synthetic reset refusal");
        client.rawUp = 0;
        client.rawDown = 0;
      },
    },
    async webhookSender(_url:string,text:string) {notices.push(text);},
  };
  const base = ['a','b'].map(label => 'https://relay-'+label+'.example.invalid/panel');
  const ids = base.map((baseUrl,i) => {
    const node=createXuiNode(options,{code:'relay-'+i,label:'Relay '+i,baseUrl,apiToken:'synthetic-test',relayIp:'192.0.2.'+(i+20),billingMultiplier:2},adminId);
    remotes.set(baseUrl,[]);
    return node.id;
  });
  const settings = (mode:'observe_only'|'auto_enforce') => updateTrafficControlSettings(options,{enforceMode:mode,pollIntervalSec:15,webhookUrl:'https://notify.example.invalid/stub'},adminId);
  function account(key:string, usage:number, reset:number, lastLive?:number) {
    return Number(db.prepare(`INSERT INTO traffic_accounts
      (account_key,display_name,monthly_quota_bytes,cycle_used_2x_bytes,cycle_started_at,cycle_reset_at,is_live_protected,auto_enforce,last_live_activity_at,created_at,updated_at)
      VALUES(?,?,?,?,?,?,1,1,?,?,?)`).run(key,key,key==='late' ? 200*GiB : GiB,usage,at(-600),at(reset),lastLive===undefined?null:at(lastLive),at(-600),at(-600)).lastInsertRowid);
  }
  let clientSequence=0;
  function leg(accountId:number,i:number,email:string,up:number) {
    const remote: MutableRemote={inboundId:1,inboundPort:8443,inboundProtocol:'vless',inboundRemark:'Fixture',inboundEnabled:true,clientUuid:'00000000-0000-4000-8000-'+String(++clientSequence).padStart(12,'0'),clientEmail:email,subId:'',flow:'',comment:'fixture',enabled:true,rawUp:up,rawDown:0,totalBytes:0,expiryTimeMs:0,resetDays:0,rawCountersVerified:true};
    remotes.get(base[i]!)!.push(remote);
    db.prepare(`INSERT INTO traffic_account_bindings
      (account_id,node_id,inbound_id,inbound_port,client_uuid,client_email,last_raw_up,last_polled_at,created_at,updated_at)
      VALUES(?,?,1,8443,?,?,?,?,?,?)`).run(accountId,ids[i],remote.clientUuid,email,up,now().toISOString(),at(-600),at(-600));
    return remote;
  }
  const row = (id:number) => db.prepare('SELECT cycle_used_2x_bytes AS used, cycle_started_at AS started, status, pending_remote_quota_sync AS pending,last_live_activity_at AS lastLive FROM traffic_accounts WHERE id=?').all(id)[0] as { used: number; started: string; status: string; pending: number; lastLive: string };
  const snapshot = (id:number) => db.prepare('SELECT last_raw_up AS up, current_up_kbps AS kbps, remote_enabled AS enabled FROM traffic_account_bindings WHERE account_id=? ORDER BY id').all(id) as { up: number; kbps: number; enabled: number }[];
  const tick = async (second:number) => {offset=second; return await runTrafficPollTick(options);};

  try {
    settings('observe_only');
    const late=account('late',6*GiB,0);
    const lateRemote=leg(late,0,'late',3*GiB);
    const exactBoundaryLeg = leg(late, 1, 'exact-boundary', GiB);
    exactBoundaryLeg.rawUp += GiB;
    lateRemote.rawUp += GiB;
    lateRemote.rawCountersVerified=false;
    const cycle = await tick(0);
    const rolled=row(late), oldLeg=snapshot(late)[0];
    assert.equal(cycle.autoResetAccounts,1);
    assert.equal(rolled.used,0);
    assert.equal(oldLeg!.up,3*GiB);
    assert.equal(snapshot(late)[1]!.up, 2 * GiB);
    assert.equal(physicalResets,0);
    lateRemote.rawCountersVerified=true;
    await tick(15);
    assert.equal(row(late).used, 0);
    assert.equal(row(late).started, at(0));
    const heldDelta = () => db.prepare(`SELECT details_json FROM traffic_control_events
      WHERE account_id=? AND event_type='cycle_meter_quarantined'`).all(late) as { details_json: string }[];
    assert.equal(heldDelta().length, 1);
    assert.equal(JSON.parse(heldDelta()[0]!.details_json).weightedDelta, 2 * GiB);
    assert.deepEqual(listTrafficAccounts(db, now).find((entry) => entry.id === late)?.latestUnattributedSample,
      { from: at(-15), to: at(15), rawBytes: GiB, weightedBytes: 2 * GiB });
    db.close();
    db = initializeDatabase(databasePath);
    await tick(15);
    assert.equal(heldDelta().length, 1);
    assert.equal(row(late).used, 0);
    lateRemote.rawUp += GiB;
    await tick(30);
    assert.equal(row(late).used, 2 * GiB);

    // Loss of visibility entirely within one cycle still permits ordinary cumulative billing.
    exactBoundaryLeg.rawUp += GiB;
    exactBoundaryLeg.rawCountersVerified = false;
    await tick(45);
    assert.equal(row(late).used, 2 * GiB);
    exactBoundaryLeg.rawCountersVerified = true;
    await tick(60);
    assert.equal(row(late).used, 4 * GiB);
    assert.equal(heldDelta().length, 1);

    settings('auto_enforce');
    const silent=account('silent-partial',2*GiB,86400,120);
    const held=leg(silent,0,'partial-ok',0);
    const failed=leg(silent,1,'partial-fail',0);
    await tick(120);
    const oldToken = ensureOrRotateTrafficAccountSubToken(db, TOKEN_KEYRING, silent, false, adminId, now,
      "https://website.example.invalid");
    for(let t=135;t<=735;t+=15) {
      held.rawUp += 281_250;
      const interim = await tick(t);
      assert.equal(interim.autoDisabledAccounts,0);
    }
    const prior=row(silent), priorLegs=snapshot(silent);
    assert.equal(prior.status,'pending_offair_disable');
    assert.equal(prior.lastLive,at(120));
    assert.equal(priorLegs[0]!.kbps,150);
    const firstZero = await tick(750);
    assert.equal(firstZero.autoDisabledAccounts, 0);
    // One missing sample interrupts the observation window.
    for (let t = 765; t <= 990; t += 15) await tick(t);
    held.rawCountersVerified = false;
    await tick(1005);
    held.rawCountersVerified = true;
    await tick(1020);
    for (let t = 1035; t <= 1290; t += 15) await tick(t);
    // A restart also discards in-memory silence evidence.
    db.close();
    db = initializeDatabase(databasePath);
    await tick(1305);
    for (let t = 1320; t <= 1905; t += 15) {
      assert.equal((await tick(t)).autoDisabledAccounts, 0);
    }
    assert.equal((await tick(1919)).autoDisabledAccounts, 0); // 599 s from first valid poll pair
    const zero = await tick(1920);
    const stopped=row(silent), stoppedLegs=snapshot(silent);
    assert.equal(stoppedLegs[0]!.kbps,0);
    assert.equal(zero.autoDisabledAccounts,0);
    assert.equal(stopped.status,'pending_offair_disable');
    assert.equal(stopped.pending,1);
    assert.deepEqual(stoppedLegs.map(item=>item.enabled),[0,1]);
    assert.deepEqual([held.enabled,failed.enabled],[false,true]);
    assert.deepEqual(disableAttempts,['partial-ok','partial-fail']);
    assert.throws(() => ensureOrRotateTrafficAccountSubToken(db, TOKEN_KEYRING, silent, true, adminId, now,
      "https://website.example.invalid"), { code: "shutdown_confirmation_pending" });
    const enabledLegId = listTrafficAccounts(db, now).find((entry) => entry.id === silent)?.bindings
      .find((binding) => binding.remoteEnabled)?.id;
    assert.ok(enabledLegId);
    await assert.rejects(fetchTrafficBindingShareLinks(options, silent, enabledLegId), { code: "shutdown_confirmation_pending" });
    const event = db.prepare("SELECT details_json AS details FROM traffic_control_events WHERE account_id=? AND event_type='auto_disable_unconfirmed'").all(silent)[0] as { details: string };
    const details = JSON.parse(event.details);
    assert.deepEqual(details.bindings.map((binding: { state: string }) => binding.state), ["disabled", "unconfirmed"]);
    assert.equal(notices.filter(text=>text.includes("已完成零重启热停机")).length, 0);

    settings("observe_only");
    await tick(1935);
    assert.deepEqual(disableAttempts, ["partial-ok", "partial-fail"]);
    assert.deepEqual([held.enabled, failed.enabled], [false, true]);
    const insufficient = await addTrafficAccountTopup(options, silent, 1024, adminId);
    assert.equal(insufficient.status, "pending_offair_disable");
    assert.deepEqual(enableAttempts, []);
    const renewed = await addTrafficAccountTopup(options, silent, 3 * GiB, adminId);
    assert.equal(renewed.status, "active");
    assert.equal(renewed.disableConfirmationPending, false);
    assert.deepEqual(ensureOrRotateTrafficAccountSubToken(db, TOKEN_KEYRING, silent, false, adminId, now,
      "https://website.example.invalid"), { ...oldToken, rotated: false });
    assert.deepEqual([held.enabled, failed.enabled], [true, true]);
    assert.deepEqual(enableAttempts, ["partial-ok", "partial-fail"]);
    settings("auto_enforce");
    await tick(1950);
    assert.deepEqual(disableAttempts, ["partial-ok", "partial-fail"]);

    // A confirmed reset establishes a physical zero; the other leg keeps its proven checkpoint.
    lateRemote.rawUp += GiB;
    exactBoundaryLeg.rawUp += GiB;
    offset = 1965;
    const reset = await resetTrafficAccountCycle(options, late, adminId);
    assert.equal(reset.cycleUsed2xBytes, 0);
    assert.equal(reset.pendingRemoteQuotaSync, true);
    assert.equal(physicalResets, 2);
    assert.equal(heldDelta().length, 3);
    assert.deepEqual(snapshot(late).map((binding) => binding.up), [0, 4 * GiB]);
    lateRemote.rawUp += GiB;
    await tick(1980);
    assert.equal(row(late).used, 2 * GiB);
    assert.equal(heldDelta().length, 3);

    db.prepare("UPDATE traffic_accounts SET extra_quota_bytes=0 WHERE id=?").run(silent);
    let signalStart: () => void = () => {};
    let release: () => void = () => {};
    const starting = new Promise<void>((resolve) => { signalStart = resolve; });
    const released = new Promise<void>((resolve) => { release = resolve; });
    beforeDisable = async (email) => {
      assert.equal(email, "partial-ok");
      signalStart();
      await released;
    };
    let awaited: ReturnType<typeof tick> | undefined;
    for (let seconds = 1995; seconds <= 2700; seconds += 15) {
      const current = tick(seconds);
      if (await Promise.race([starting.then(() => true), current.then(() => false)])) {
        awaited = current;
        break;
      }
    }
    assert.ok(awaited, "an actual relay request must be in flight");
    try {
      const during = await addTrafficAccountTopup(options, silent, 3 * GiB, adminId);
      assert.equal(during.status, "active");
      assert.equal(during.disableConfirmationPending, true);
      assert.deepEqual(enableAttempts, ["partial-ok", "partial-fail"]);
    } finally {
      release();
    }
    assert.equal((await awaited).autoDisabledAccounts, 0);
    assert.equal(row(silent).status, "active");
    assert.deepEqual(disableAttempts, ["partial-ok", "partial-fail", "partial-ok"]);
    assert.deepEqual([held.enabled, failed.enabled], [false, true]);
    assert.equal(notices.filter(text => text.includes("已完成零重启热停机")).length, 0);

    beforeDisable = undefined;
    const activationFixture = (name: string, status: string) => {
      const id = account(name, 0, 86_400);
      db.prepare("UPDATE traffic_accounts SET status=?, standalone_ends_at=?, last_synced_ends_at=? WHERE id=?")
        .run(status, at(86_400), at(0), id);
      const primary = leg(id, 0, name + "-one", 0);
      const backup = leg(id, 1, name + "-two", 0);
      primary.enabled = false;
      backup.enabled = false;
      db.prepare("UPDATE traffic_account_bindings SET remote_enabled=0 WHERE account_id=?").run(id);
      return { id, primary, backup };
    };
    const latest = (id: number) => listTrafficAccounts(db, now).find((entry) => entry.id === id)!;
    const successes = (id: number, event: string) => db.prepare(
      "SELECT id FROM traffic_control_events WHERE account_id=? AND event_type=?",
    ).all(id, event).length;

    const auto = activationFixture("renewal-readback", "disabled_expired");
    acknowledgeWithoutEnabling = auto.backup.clientEmail;
    const renewalCheck = offset + 15;
    await tick(renewalCheck);
    assert.equal(latest(auto.id).status, "disabled_expired");
    assert.equal(latest(auto.id).enableRetryMode, "automatic");
    assert.equal(latest(auto.id).pendingRemoteQuotaSync, true);
    assert.deepEqual(latest(auto.id).pendingEnableLegs.map((item) => item.state), ["enabled", "disabled"]);
    assert.equal(successes(auto.id, "auto_reenabled_after_renewal"), 0);
    const autoAttempts = enableAttempts.length;
    acknowledgeWithoutEnabling = null;
    await tick(renewalCheck + 15);
    assert.deepEqual(enableAttempts.slice(autoAttempts), [auto.backup.clientEmail]);
    assert.deepEqual([auto.primary.enabled, auto.backup.enabled], [true, true]);
    assert.equal(latest(auto.id).status, "active");
    assert.equal(latest(auto.id).enableConfirmationPending, false);
    assert.equal(latest(auto.id).pendingRemoteQuotaSync, false);
    await tick(renewalCheck + 30);
    assert.equal(successes(auto.id, "auto_reenabled_after_renewal"), 1);

    const manual = activationFixture("manual-readback", "disabled_manual");
    refuseEnable = manual.backup.clientEmail;
    const manualPending = await setTrafficAccountManualEnable(options, manual.id, true, adminId);
    assert.equal(manualPending.status, "disabled_manual");
    assert.equal(manualPending.enableRetryMode, "manual");
    assert.equal(successes(manual.id, "manual_enable"), 0);
    const manualAttempts = enableAttempts.length;
    refuseEnable = null;
    await tick(renewalCheck + 45);
    assert.deepEqual(enableAttempts.slice(manualAttempts), []);
    assert.equal(latest(manual.id).enableConfirmationPending, true);
    const manualReady = await setTrafficAccountManualEnable(options, manual.id, true, adminId);
    assert.deepEqual(enableAttempts.slice(manualAttempts), [manual.backup.clientEmail]);
    assert.equal(manualReady.status, "active");
    assert.equal(manualReady.enableConfirmationPending, false);
    assert.equal(successes(manual.id, "manual_enable"), 1);

    const manualExpired = activationFixture("manual-expired-retry", "disabled_manual");
    refuseEnable = manualExpired.backup.clientEmail;
    const beforeExpiry = await setTrafficAccountManualEnable(options, manualExpired.id, true, adminId);
    assert.equal(beforeExpiry.enableConfirmationPending, true);
    db.prepare("UPDATE traffic_accounts SET standalone_ends_at=? WHERE id=?").run(at(0), manualExpired.id);
    refuseEnable = null;
    const expiryAttempts = enableAttempts.length;
    await assert.rejects(setTrafficAccountManualEnable(options, manualExpired.id, true, adminId),
      { code: "enable_confirmation_pending" });
    assert.deepEqual(enableAttempts.slice(expiryAttempts), []);
    assert.equal(latest(manualExpired.id).status, "disabled_manual");
    assert.equal(successes(manualExpired.id, "manual_enable"), 0);

    const staged = activationFixture("manual-route-staged", "disabled_manual");
    db.prepare("UPDATE traffic_account_bindings SET route_status='pending_idle_apply' WHERE account_id=?").run(staged.id);
    const stagedAttempts = enableAttempts.length;
    const stagedResult = await setTrafficAccountManualEnable(options, staged.id, true, adminId);
    assert.equal(stagedResult.enableConfirmationPending, true);
    assert.equal(stagedResult.status, "disabled_manual");
    assert.deepEqual(enableAttempts.slice(stagedAttempts), []);
    assert.equal(successes(staged.id, "manual_enable"), 0);

    const missing = activationFixture("missing-enable-readback", "disabled_manual");
    hideEnabledReadback = missing.backup.clientEmail;
    const missingResult = await setTrafficAccountManualEnable(options, missing.id, true, adminId);
    assert.equal(missingResult.enableConfirmationPending, true);
    assert.deepEqual(missingResult.pendingEnableLegs.map((item) => item.state), ["enabled", "unconfirmed"]);
    assert.equal(successes(missing.id, "manual_enable"), 0);
    const afterMissing = enableAttempts.length;
    hideEnabledReadback = null;
    const verifiedWithoutRewrite = await setTrafficAccountManualEnable(options, missing.id, true, adminId);
    assert.equal(verifiedWithoutRewrite.status, "active");
    assert.deepEqual(enableAttempts.slice(afterMissing), []);
    assert.equal(successes(missing.id, "manual_enable"), 1);

    const cancelled = activationFixture("operator-cancelled-enable", "disabled_manual");
    let beganEnable: () => void = () => {};
    let releaseEnable: () => void = () => {};
    const enableStarted = new Promise<void>((resolve) => { beganEnable = resolve; });
    const enableReleased = new Promise<void>((resolve) => { releaseEnable = resolve; });
    beforeEnable = async (email) => {
      assert.equal(email, cancelled.primary.clientEmail);
      beganEnable();
      await enableReleased;
    };
    const cancellationCalls = enableAttempts.length;
    const enabling = setTrafficAccountManualEnable(options, cancelled.id, true, adminId);
    await enableStarted;
    const stopping = setTrafficAccountManualEnable(options, cancelled.id, false, adminId);
    releaseEnable();
    await enabling;
    const cancellationResult = await stopping;
    beforeEnable = undefined;
    assert.equal(cancellationResult.status, "disabled_manual");
    assert.equal(cancellationResult.enableConfirmationPending, false);
    assert.deepEqual([cancelled.primary.enabled, cancelled.backup.enabled], [false, false]);
    assert.deepEqual(enableAttempts.slice(cancellationCalls), [cancelled.primary.clientEmail]);
    assert.equal(successes(cancelled.id, "manual_enable"), 0);

    const revoked = activationFixture("revoked-renewal", "disabled_expired");
    const eligibleAttempts = enableAttempts.length;
    cancelRenewalOnEnable = () => {
      db.prepare("UPDATE traffic_accounts SET standalone_ends_at=? WHERE id=?").run(at(0), revoked.id);
      cancelRenewalOnEnable = undefined;
    };
    await tick(renewalCheck + 60);
    assert.deepEqual(enableAttempts.slice(eligibleAttempts), [revoked.primary.clientEmail]);
    assert.deepEqual([revoked.primary.enabled, revoked.backup.enabled], [true, false]);
    assert.equal(latest(revoked.id).status, "disabled_expired");
    assert.equal(successes(revoked.id, "auto_reenabled_after_renewal"), 0);
    await tick(renewalCheck + 75);
    assert.deepEqual(enableAttempts.slice(eligibleAttempts), [revoked.primary.clientEmail]);
    assert.equal(latest(revoked.id).enableConfirmationPending, true);
    for (let seconds = 90; seconds <= 720; seconds += 15) await tick(renewalCheck + seconds);
    for (const invalid of [manualExpired, revoked]) {
      assert.deepEqual([invalid.primary.enabled, invalid.backup.enabled], [false, false]);
      assert.equal(latest(invalid.id).enableConfirmationPending, false);
      assert.equal(successes(invalid.id, "enable_revocation_confirmed"), 1);
    }
    assert.deepEqual(enableAttempts.slice(eligibleAttempts), [revoked.primary.clientEmail]);
  } finally {
    db.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

function meterFixture() {
  const directory = mkdtempSync(join(tmpdir(), "nsp-meter-atomic-"));
  const path = join(directory, "synthetic.sqlite");
  let db = initializeDatabase(path);
  let tickTime = Date.parse("2026-12-14T00:00:00Z");
  let whileSampling: (() => void) | undefined;
  const notices: string[] = [];
  const remotes = new Map<string, Array<{ -readonly [Key in keyof XuiRemoteClient]: XuiRemoteClient[Key] }>>();
  const opts: import("../src/traffic/traffic-service.js").TrafficServiceRuntimeOptions = {
    get database() { return db; },
    encKeyring: TOKEN_KEYRING, enablePeriodicExitProbe: false, now: () => new Date(tickTime),
    async webhookSender(_target, message) { notices.push(message); },
    xuiClient: {
      ...createRouterFixture().xuiClient,
      async listInbounds(auth) {
        const members = remotes.get(auth.baseUrl);
        assert.ok(members);
        const clients = structuredClone(members);
        if (auth.baseUrl.includes("atomic-b")) whileSampling?.();
        return [{ id: 1, port: 8443, protocol: "vless", remark: "Synthetic",
          enabled: true, defaultFlow: "", requiresRoutingConfirm: false, clients }];
      },
    },
  };
  const admin = insertAuthenticationUser(db, {
    email: "atomic-fixture@example.invalid", passwordHash: "inert", role: "admin", status: "active",
  });
  updateTrafficControlSettings(opts, { enforceMode: "observe_only", pollIntervalSec: 15,
    webhookUrl: "https://notify.example.invalid/meter" }, admin);
  const nodes = ["a", "b"].map((side, i) => {
    const url = "https://atomic-" + side + ".example.invalid/panel";
    remotes.set(url, []);
    const node = createXuiNode(opts, { code: "atomic-" + side, label: "Synthetic " + side,
      baseUrl: url, apiToken: "synthetic", relayIp: "192.0.2." + (50 + i), billingMultiplier: 2 }, admin);
    return { id: node.id, url };
  });
  const epoch = new Date(tickTime).toISOString();
  const id = Number(db.prepare(`INSERT INTO traffic_accounts
    (account_key, display_name, monthly_quota_bytes, cycle_started_at, cycle_days, created_at, updated_at)
    VALUES ('atomic-account', 'Synthetic', 1073741824, ?, 0, ?, ?)`).run(epoch, epoch, epoch).lastInsertRowid);
  const legs = Array.from({ length: 6 }, (_, i) => {
    const node = nodes[i < 3 ? 0 : 1]!;
    const client = {
      inboundId: 1, inboundPort: 8443, inboundProtocol: "vless", inboundRemark: "Synthetic",
      inboundEnabled: true, clientUuid: "00000000-0000-4000-8000-" + String(i + 1).padStart(12, "0"),
      clientEmail: "synthetic-" + i, subId: "", flow: "", comment: "", enabled: true,
      rawUp: 100, rawDown: 100, totalBytes: 0, expiryTimeMs: 0, resetDays: 0, rawCountersVerified: true,
    };
    remotes.get(node.url)!.push(client);
    db.prepare(`INSERT INTO traffic_account_bindings
      (account_id, node_id, inbound_id, inbound_port, client_uuid, client_email, last_raw_up,
        last_raw_down, last_polled_at, created_at, updated_at) VALUES (?,?,1,8443,?,?,100,100,?,?,?)`)
      .run(id, node.id, client.clientUuid, client.clientEmail, epoch, epoch, epoch);
    return client;
  });
  return {
    id, legs, notices,
    get db() { return db; },
    changeWhileSampling(fn: () => void) { whileSampling = fn; },
    async tick() { tickTime += 15_000; await runTrafficPollTick(opts); },
    reopen() { db.close(); db = initializeDatabase(path); },
    state() {
      const used = (db.prepare("SELECT cycle_used_2x_bytes AS used FROM traffic_accounts WHERE id=?").all(id)[0] as { used: number }).used;
      const water = db.prepare("SELECT last_raw_up AS up, last_raw_down AS down FROM traffic_account_bindings WHERE account_id=? ORDER BY id")
        .all(id) as { up: number; down: number }[];
      return { used, water: water.map(({ up, down }) => [up, down]) };
    },
    close() { db.close(); rmSync(directory, { recursive: true, force: true }); },
  };
}

for (const failure of ["fourth checkpoint", "account ledger", "no failure"] as const) {
  test(`meter commits all six 2X samples atomically and replays once after ${failure}`, async () => {
    const f = meterFixture();
    try {
      assert.equal(f.db.pragma("journal_mode", { simple: true }), "wal");
      for (const leg of f.legs) leg.rawUp = 150;
      // A simultaneous real intervention on a routed email creates a risk
      // event and webhook only once the checkpoints and the debit commit.
      f.db.prepare("UPDATE traffic_account_bindings SET inbound_port=443 WHERE client_email='synthetic-0'").run();
      f.legs[0]!.clientEmail = "synthetic-routed-email";
      const riskEvents = () => f.db.prepare(`SELECT id FROM traffic_control_events
        WHERE account_id=? AND event_type='port_443_email_changed_warning'`).all(f.id).length;
      const snapshot = [];
      if (failure === "fourth checkpoint") {
        f.db.exec(`CREATE TEMP TRIGGER fail_meter_binding BEFORE UPDATE OF last_raw_up ON traffic_account_bindings
          WHEN NEW.client_email = 'synthetic-3' BEGIN SELECT RAISE(ABORT, 'synthetic meter checkpoint failure'); END;`);
      } else if (failure === "account ledger") {
        f.db.exec(`CREATE TEMP TRIGGER fail_meter_ledger BEFORE UPDATE OF cycle_used_2x_bytes ON traffic_accounts
          WHEN NEW.cycle_used_2x_bytes > OLD.cycle_used_2x_bytes BEGIN SELECT RAISE(ABORT, 'synthetic meter ledger failure'); END;`);
      }
      if (failure !== "no failure") {
        await assert.rejects(f.tick(), /synthetic meter (checkpoint|ledger) failure/);
        f.reopen(); // A separate handle proves committed state and drops the transaction-local fault.
        snapshot.push(f.state());
        assert.equal(riskEvents(), 0);
        assert.equal(f.notices.length, 0);
      }
      await f.tick();
      snapshot.push(f.state());
      await f.tick();
      snapshot.push(f.state());
      const first = { used: 0, water: Array.from({ length: 6 }, () => [100, 100]) };
      const once = { used: 600, water: Array.from({ length: 6 }, () => [150, 100]) };
      assert.deepEqual(snapshot, failure === "no failure" ? [once, once] : [first, once, once]);
      assert.equal(riskEvents(), 1);
      assert.equal(f.notices.filter((msg) => msg.includes("路由风险告警")).length, 1);
    } finally {
      f.close();
    }
  });
}

for (const [low, healthy] of [["rawUp", "rawDown"], ["rawDown", "rawUp"]] as const) {
  test(`unverified low ${low} holds its own checkpoint while ${healthy} still bills`, async () => {
    const f = meterFixture();
    try {
      const [leg] = f.legs;
      assert.ok(leg);
      const actual = [];
      for (const [bad, good] of [[90, 110], [100, 120], [120, 130], [120, 130]] as const) {
        leg[low] = bad;
        leg[healthy] = good;
        await f.tick();
        const snap = f.state();
        actual.push({ used: snap.used, water: snap.water[0] });
      }
      const checkpoint = (a: number, b: number) => low === "rawUp" ? [a, b] : [b, a];
      assert.deepEqual(actual, [{ used: 20, water: checkpoint(100, 110) }, { used: 40, water: checkpoint(100, 120) },
        { used: 100, water: checkpoint(120, 130) }, { used: 100, water: checkpoint(120, 130) }]);
    } finally {
      f.close();
    }
  });
}

test("one-direction unverified rollback and catch-up contribute 0, 0, then 40 at 2X", async () => {
  const f = meterFixture();
  try {
    const history = [];
    for (const up of [90, 100, 120]) {
      f.legs[0]!.rawUp = up;
      await f.tick();
      history.push(f.state().used);
    }
    assert.deepEqual(history, [0, 0, 40]);
  } finally {
    f.close();
  }
});

test("a sample already taken from an old identity cannot advance a replacement binding", async () => {
  const f = meterFixture();
  try {
    f.legs[0]!.rawUp = 150;
    f.legs[1]!.rawUp = 150;
    f.changeWhileSampling(() => {
      f.db.prepare("UPDATE traffic_account_bindings SET client_uuid=?, last_raw_up=0 WHERE client_email='synthetic-0'")
        .run("00000000-0000-4000-8000-000000000061");
    });
    await f.tick();
    const state = f.state();
    assert.equal(state.used, 100);
    assert.deepEqual(state.water.slice(0, 2), [[0, 100], [150, 100]]);
  } finally {
    f.close();
  }
});

test("changing the account cycle during remote collection rejects the old checkpoints", async () => {
  const f = meterFixture();
  try {
    for (const client of f.legs) client.rawUp = 150;
    f.changeWhileSampling(() => {
      f.db.prepare("UPDATE traffic_accounts SET cycle_started_at=? WHERE id=?")
        .run("2026-12-14T00:00:15.000Z", f.id);
    });
    await f.tick();
    assert.deepEqual(f.state(), { used: 0, water: Array.from({ length: 6 }, () => [100, 100]) });
  } finally {
    f.close();
  }
});

test("a direction held low across cycles keeps its own pre-cycle timestamp even after reopening", async () => {
  const f = meterFixture();
  try {
    const leg = f.legs[0]!;
    leg.rawUp = 90;
    leg.rawDown = 110;
    await f.tick();
    assert.equal(f.state().used, 20);
    f.db.prepare("UPDATE traffic_accounts SET cycle_started_at=?, cycle_used_2x_bytes=0 WHERE id=?")
      .run("2026-12-14T00:00:15.000Z", f.id);
    f.reopen();
    leg.rawDown = 120;
    await f.tick();
    assert.deepEqual([f.state().used, f.state().water[0]], [20, [100, 120]]);
    leg.rawUp = 120;
    leg.rawDown = 130;
    await f.tick();
    await f.tick();
    assert.deepEqual([f.state().used, f.state().water[0]], [40, [120, 130]]);
    const entries = f.db.prepare(`SELECT details_json FROM traffic_control_events
      WHERE account_id=? AND event_type='cycle_meter_quarantined'`).all(f.id) as { details_json: string }[];
    assert.equal(entries.length, 1);
    const held = JSON.parse(entries[0]!.details_json);
    assert.deepEqual([held.rawDeltaUp, held.rawDeltaDown, held.weightedDelta, held.previousSampleAt],
      [20, 0, 40, "2026-12-14T00:00:00.000Z"]);
  } finally {
    f.close();
  }
});
