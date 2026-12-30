import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import tls from "node:tls";

import { runCli } from "../hub/app/cli.mjs";
import { buildHubExpansionArtifacts, buildSpokeExpansionArtifacts, generateOneTimeSetupKey } from "../hub/app/deploy_generator.mjs";
import { DnsManager, parseBlocklistText } from "../hub/app/dns_manager.mjs";
import { evaluatePacket, renderIptablesPlan, siteGroupsCanCommunicate } from "../hub/app/firewall_manager.mjs";
import { FrrManager } from "../hub/app/frr_manager.mjs";
import { LanDeviceManager, expandIpv4CidrHosts, parseIpNeighOutput, parseProcNetArp, probeTcpPort } from "../spoke/app/lan_discovery.mjs";
import { GatewayManager } from "../hub/app/gateway_manager.mjs";
import { HAManager } from "../hub/app/ha_manager.mjs";
import { InstallAndEnvManager, HUB_EDITABLE_ENV_KEYS } from "../hub/app/install_env.mjs";
import { classifyCidr } from "../hub/app/ip_utils.mjs";
import { renderSwanctlS2sConf, renderVendorExport } from "../hub/app/ipsec_s2s_manager.mjs";
import { buildSafeBpfFilter, getUserOwnedProfiles, parseTcpdumpLine } from "../hub/app/packet_monitor.mjs";
import { buildPkcePair, mapClaimsToRole, validateOidcIssuerUrl, verifyIdTokenJwt } from "../hub/app/oidc_manager.mjs";
import { PqcKemDaemon, defaultPqcKemConfig, deriveWgPskFromKem, verifyMlDsa87 } from "../hub/app/pqc_kem_daemon.mjs";
import { installCustomCert, issueCertbotCert } from "../hub/app/pqc_manager.mjs";
import { MultiProtocolManager } from "../hub/app/protocols_manager.mjs";
import { PskRotationManager } from "../hub/app/psk_rotation_manager.mjs";
import { QosTrafficManager } from "../hub/app/qos_traffic_manager.mjs";
import { RegressionCheckManager, UpdateCheckManager, compareVersions } from "../hub/app/regression_update_manager.mjs";
import {
  AuditLogManager,
  AuthRateLimiter,
  buildOtpAuthUri,
  computeKeyAgeDays,
  consumeRecoveryCode,
  decryptBackupBundle,
  diffSettings,
  encryptBackupBundle,
  formatWebhookPayload,
  generateRecoveryCodes,
  generateTotpSecret,
  renderPrometheusMetrics,
  totpCode,
  validateWebhookUrl,
  verifyMetricsAccess,
  verifyTotp,
} from "../hub/app/security_ops.mjs";
import { computeSpeedMetric, signSpeedtestRequest, verifySpeedtestSignature } from "../hub/app/speedtest_manager.mjs";
import { SSOTokenManager, deriveSpokeSsoKey, hashPassword, hashPasswordAsync, loadOrCreateSessionSecret, verifyCsrfRequest, verifyPassword, verifyPasswordAsync } from "../hub/app/sso_manager.mjs";
import { StateStore } from "../hub/app/storage.mjs";
import { HubTCPObfuscationServer, MAX_RELAY_CLIENTS, MAX_RELAY_RECV_BUF, buildStealthPreamble, verifyStealthPreamble, deriveRelayKey } from "../hub/app/tcp_relay.mjs";
import { SpokeTlsStealthClient } from "../spoke/app/stealth_client.mjs";
import { computeSpokeToSpokePath, runKernelRouteGet, runTracePing } from "../hub/app/traffic_tracer.mjs";
import { WireGuardManager, electSpokeFailoverWinners, generateKeypair, generatePsk } from "../hub/app/wg_manager.mjs";
import { formatStressReport } from "../scripts/stress-failover-suite.mjs";

function withTmpDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-n24-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("1. CIDR classification for IPv4, IPv6 ULA & IPv6 GUA", () => {
  assert.equal(classifyCidr("192.168.10.0/24"), "ipv4");
  assert.equal(classifyCidr("fd00:10::/64"), "ipv6-ula");
  assert.equal(classifyCidr("fc12:3456::/48"), "ipv6-ula");
  assert.equal(classifyCidr("2001:db8:10::/64"), "ipv6-gua");
  assert.equal(classifyCidr("2a01:4f8:1234::/48"), "ipv6-gua");
});

test("2. Dual-stack Spoke creation, overlap detection & config rendering", () => {
  withTmpDir((dir) => {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    store.updateHub({ public_endpoint: "hub1.example.com", failover_endpoints: ["hub2.example.com", "hub3.example.com"] });
    const s1 = store.createSpoke({ name: "berlin", lan_subnets: ["172.30.10.0/24", "fd00:10::/64", "2001:db8:10::/64"] });
    assert.equal(s1.tunnel_ip_v4, "10.100.0.2");
    assert.equal(s1.tunnel_ip_v6, "fd10:100::2");
    assert.throws(() => store.createSpoke({ name: "dup-v4", lan_subnets: ["172.30.10.128/25"] }));
    assert.throws(() => store.createSpoke({ name: "dup-ula", lan_subnets: ["fd00:10::/64"] }));
    assert.throws(() => store.createSpoke({ name: "dup-gua", lan_subnets: ["2001:db8:10::/64"] }));

    const s2 = store.createSpoke({ name: "munich", lan_subnets: ["172.30.20.0/24", "fd00:20::/64"] });
    const wg = new WireGuardManager(path.join(dir, "wg"));
    const hubConf = wg.renderHubConfig(store.snapshot());
    assert.match(hubConf, /10\.100\.0\.1\/24, fd10:100::1\/64/);
    assert.match(hubConf, /PresharedKey =/);
    const spokeConf = wg.renderSpokeConfig(store.snapshot(), s1.id);
    assert.match(spokeConf, /172\.30\.20\.0\/24/);
    assert.match(spokeConf, /Failover Hub #1 Endpoint: hub2\.example\.com:51820/);
    assert.ok(s2.id);
  });
});

test("3. Spoke Failover A/B shared LAN election & manual switch", () => {
  withTmpDir((dir) => {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    const a = store.createSpoke({ name: "ber-a", lan_subnets: ["172.30.10.0/24"], failover_group: "berlin-hq", failover_role: "A", failover_priority: 100 });
    const b = store.createSpoke({ name: "ber-b", lan_subnets: ["172.30.10.0/24"], failover_group: "berlin-hq", failover_role: "B", failover_priority: 90 });
    assert.equal(electSpokeFailoverWinners(store.snapshot(), new Set([a.id, b.id]))["berlin-hq"], a.id);
    assert.equal(electSpokeFailoverWinners(store.snapshot(), new Set([b.id]))["berlin-hq"], b.id);
    store.setSpokeFailoverPin("berlin-hq", b.id);
    assert.equal(electSpokeFailoverWinners(store.snapshot(), new Set([a.id, b.id]))["berlin-hq"], b.id);
  });
});

test("4. Roaming Clients Multi-Hub profiles, One-Time Share burn & GUA auto-sync", () => {
  withTmpDir((dir) => {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    store.updateHub({ public_endpoint: "hub1.example.com", failover_endpoints: ["hub2.example.com", "hub3.example.com"] });
    const sp = store.createSpoke({ name: "berlin", lan_subnets: ["172.30.10.0/24", "fd00:10::/64", "2001:db8:10::/64"] });
    const cli = store.createRoamingClient({ name: "iphone-thomas", tunnel_mode: "split", dns: "172.30.10.53", expires_at: "2099-01-01T00:00:00Z" });
    const wg = new WireGuardManager(path.join(dir, "wg"));
    const cfgs = wg.renderRoamingClientConfigs(store.snapshot(), cli);
    assert.equal(cfgs.profiles.length, 3);

    const tok = store.createClientShareToken(cli.id);
    assert.ok(store.consumeClientShareToken(tok.token));
    assert.equal(store.consumeClientShareToken(tok.token), null);
    assert.equal(store.getRoamingClient(cli.id).private_key, null);

    const upd = store.updateSpokeGuaPrefix(sp.id, "2003:e5:9a44:200::/64");
    assert.ok(upd.lan_subnets.includes("2003:e5:9a44:200::/64"));
    assert.ok(!upd.lan_subnets.includes("2001:db8:10::/64"));
  });
});

test("5. TOTP-MFA (RFC 6238), 8 Recovery Codes & Docker CLI emergency reset", () => {
  withTmpDir((dir) => {
    const stateFile = path.join(dir, "state.json");
    const store = new StateStore(stateFile, generateKeypair, generatePsk);
    const secret = generateTotpSecret();
    assert.match(buildOtpAuthUri("admin", secret), /^otpauth:\/\/totp\//);
    const now = 1798500000;
    const code = totpCode(secret, now);
    assert.equal(code.length, 6);
    assert.equal(verifyTotp(secret, code, { forTime: now }), true);
    assert.equal(verifyTotp(secret, code, { forTime: now + 30 }), true);

    const { plain, hashed } = generateRecoveryCodes(8);
    assert.equal(plain.length, 8);
    store.confirmUserMfaEnrollment("admin", secret, hashed);
    assert.equal(store.getUserByUsername("admin").mfa_enabled, true);

    const r1 = consumeRecoveryCode(plain[0], store.getUserByUsername("admin").mfa_recovery_hashes);
    assert.equal(r1.ok, true);
    assert.equal(r1.remaining.length, 7);
    assert.equal(consumeRecoveryCode(plain[0], r1.remaining).ok, false);

    assert.equal(runCli(["--state-file", stateFile, "reset-mfa", "--user", "admin"]), 0);
    const reloaded = new StateStore(stateFile, generateKeypair, generatePsk);
    assert.equal(reloaded.getUserByUsername("admin").mfa_enabled, false);
  });
});

test("6. Tamper-evident SHA-256 hash-chained Audit Log", () => {
  withTmpDir((dir) => {
    const lf = path.join(dir, "audit.jsonl");
    const audit = new AuditLogManager(lf, "hub-1");
    const e1 = audit.append({ actor: "admin", action: "AUTH_LOGIN_OK", target: "hub" });
    const e2 = audit.append({ actor: "admin", action: "WG_KEY_ROTATED", target: "berlin", severity: "warn" });
    assert.equal(e2.prev_hash, e1.entry_hash);
    assert.equal(audit.verifyChain().valid, true);

    fs.writeFileSync(lf, fs.readFileSync(lf, "utf8").replace("AUTH_LOGIN_OK", "TAMPERED"));
    const bad = audit.verifyChain();
    assert.equal(bad.valid, false);
    assert.equal(bad.first_broken_seq, 1);
  });
});

test("7. AES-256-GCM Encrypted Backups roundtrip & tamper rejection", () => {
  const sample = { hub: { public_endpoint: "hub1.vpn.example.com", private_key: "TOP_SECRET_KEY" } };
  assert.throws(() => encryptBackupBundle(sample, "short"));
  const env = encryptBackupBundle(sample, "StrongPassphrase2026!Node24");
  assert.equal(env.cipher, "AES-256-GCM");
  assert.ok(!JSON.stringify(env).includes("TOP_SECRET_KEY"));

  const dec = decryptBackupBundle(env, "StrongPassphrase2026!Node24");
  assert.equal(dec.hub.private_key, "TOP_SECRET_KEY");
  assert.throws(() => decryptBackupBundle(env, "WrongPassphrase2026!Node24"));

  const ctBuf = Buffer.from(env.ciphertext_b64, "base64");
  ctBuf[0] ^= 0xff;
  assert.throws(() => decryptBackupBundle({ ...env, ciphertext_b64: ctBuf.toString("base64") }, "StrongPassphrase2026!Node24"));
});

test("8. Multi-Protocol engine, SoftEther AEAD ciphers/HA SSTP & Spoke AllowedIPs", () => {
  withTmpDir((dir) => {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    store.updateHub({ public_endpoint: "hub1.example.com", failover_endpoints: ["hub2.example.com"] });
    const sp = store.createSpoke({ name: "berlin", lan_subnets: ["172.30.10.0/24"] });
    assert.throws(() => store.updateSoftether({ cipher: "RC4-MD5" }));
    store.updateSoftether({ enabled: true, cipher: "TLS_AES_256_GCM_SHA384", ha_failover_mode: "active-active", enable_sstp: true });
    const seUser = store.addSoftetherUser("alice", "Pass2026!");
    for (const p of ["strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"]) store.updateProtocol(p, { enabled: true });

    const wg = new WireGuardManager(path.join(dir, "wg"));
    const spokeConf = wg.renderSpokeConfig(store.snapshot(), sp.id);
    for (const cidr of ["10.130.0.0/24", "10.135.0.0/24", "100.64.0.0/10", "10.140.0.0/24", "10.145.0.0/24"]) {
      assert.ok(spokeConf.includes(cidr), `Missing ${cidr} in Spoke AllowedIPs`);
    }

    const gw = new GatewayManager(path.join(dir, "gw"));
    const sstp = gw.renderSstpClientScript(store.snapshot(), seUser.username, "windows");
    assert.match(sstp.content, /VardNet-SSTP-Failover-1/);

    const pm = new MultiProtocolManager(path.join(dir, "proto"), path.join(dir, "logs"));
    assert.match(pm.renderSwanctlConf(store.snapshot()), /vardnet-ikev2/);
    assert.match(pm.renderOcservConf(store.snapshot()), /ipv4-network = 10\.135\.0\.0\/24/);
    assert.match(pm.renderHeadscaleConf(store.snapshot()), /vardnet\.internal/);
    assert.match(pm.renderNebulaHubConf(store.snapshot()), /am_lighthouse: true/);
  });
});

test("9. SSO replay protection, One-Time Install Key, Speedtest HMAC & Prometheus metrics", () => {
  withTmpDir((dir) => {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    const sso = new SSOTokenManager();
    const key = store.getSso().signing_key;
    const tok = sso.issueToken({ signingKey: key, username: "admin", role: "admin", issuer: "hub-1", audience: "hub-2" });
    assert.equal(sso.verifyToken(tok, key, "hub-2", true).sub, "admin");
    assert.throws(() => sso.verifyToken(tok, key, "hub-2", true)); // replay blocked
    assert.ok(verifyPassword("secret", hashPassword("secret")));
    assert.equal(deriveSpokeSsoKey(key, "sp1").length, 64);

    process.env.VARDNET_INSTALL_KEY = "VARD-1111-2222-3333-4444";
    const envMgr = new InstallAndEnvManager(path.join(dir, "env"), HUB_EDITABLE_ENV_KEYS, "hub");
    assert.equal(envMgr.isSetupRequired(), true);
    assert.equal(envMgr.verifyAndBurnInstallKey("VARD-1111-2222-3333-4444"), true);
    assert.equal(envMgr.isSetupRequired(), false);
    delete process.env.VARDNET_INSTALL_KEY;

    const ts = String(Math.floor(Date.now() / 1000));
    const sig = signSpeedtestRequest("st-key", ts, "download:4");
    assert.equal(verifySpeedtestSignature("st-key", ts, sig, "download:4").ok, true);
    assert.equal(verifySpeedtestSignature("st-key", ts, sig, "download:8").ok, false);

    const mon = store.getMonitoring();
    assert.equal(verifyMetricsAccess(`Bearer ${mon.metrics_token}`, "10.100.0.5", mon.metrics_token, ["10.100.0.0/24"]).ok, true);
    assert.equal(verifyMetricsAccess(`Bearer ${mon.metrics_token}`, "198.51.100.9", mon.metrics_token, ["10.100.0.0/24"]).ok, false);

    const prom = renderPrometheusMetrics({
      snap: store.snapshot(),
      haStatus: { node_id: "hub-1", is_active: true, has_quorum: true, cluster_size: 3, reachable_nodes: 3 },
      telemetry: {},
      auditHealth: { valid: true, total_entries: 2 },
      speedtests: [{ target_type: "hub", target_id: "hub-2", target_name: "hub-2", download_mbps: 910.5, upload_mbps: 880.1, rtt_ms: 1.5, jitter_ms: 0.2, ok: true }],
    });
    assert.match(prom, /runtime="nodejs24"/);
    assert.match(prom, /vardnet_speedtest_download_mbps.*910\.5/);
    for (const prov of ["discord", "slack", "telegram", "gotify", "generic"]) {
      const f = formatWebhookPayload({ provider: prov, url: "https://hooks.example.com/x", bot_token: "t", chat_id: "1" }, { eventType: "test", title: "T", message: "M" });
      assert.ok(f.url.startsWith("https://"));
    }
    assert.ok(computeKeyAgeDays("2020-01-01T00:00:00Z") > 90);
  });
});

test("10. One-Click Wizard (LAN-LAN, RW-LAN, RW-WAN) & SoftEther Multi-Hub Failover", () => {
  withTmpDir((dir) => {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    store.updateHub({ public_endpoint: "hub1.vpn.example.com", failover_endpoints: ["hub2.vpn.example.com", "hub3.vpn.example.com"] });
    const se = store.updateSoftether({ enabled: true, enable_sstp: true, ha_failover_mode: "active-active", failover_pinned_hub: "hub-2" });
    assert.equal(se.failover_pinned_hub, "hub-2");
    const u = store.addSoftetherUser("win-user", "Pass2026!");
    const gw = new GatewayManager(path.join(dir, "gw"));

    // Roadwarrior -> LAN (Split Tunnel) vs Roadwarrior -> WAN (Full Tunnel)
    const sstpSplit = gw.renderSstpClientScript(store.snapshot(), u.username, "windows", { fullTunnel: false });
    const sstpFull = gw.renderSstpClientScript(store.snapshot(), u.username, "windows", { fullTunnel: true });
    assert.match(sstpSplit.content, /-SplitTunneling/);
    assert.ok(!sstpFull.content.includes("-SplitTunneling"));
    assert.match(sstpFull.content, /VardNet-SSTP-Failover-2/);

    const ovpnFull = gw.renderOvpnClientProfile(store.snapshot(), "rw-wan-user", { fullTunnel: true });
    assert.match(ovpnFull, /redirect-gateway def1 ipv6/);
  });
});

test("11. SoftEther External Access Hardening (adminip.txt loopback/wg-ha lock & random admin secret)", () => {
  withTmpDir((dir) => {
    const gw = new GatewayManager(path.join(dir, "gw"));
    const lock = gw.writeSoftetherAdminIpLock({ allow_wgha_admin: true });
    assert.ok(lock.allowed_ips.includes("127.0.0.1"));
    assert.ok(lock.allowed_ips.includes("::1"));
    assert.ok(lock.allowed_ips.includes("10.250.0.0/24"));
    const adminIpFile = path.join(dir, "gw", "softether", "adminip.txt");
    assert.ok(fs.existsSync(adminIpFile));
    const txt = fs.readFileSync(adminIpFile, "utf8");
    assert.match(txt, /127\.0\.0\.1/);
    assert.ok(!txt.includes("0.0.0.0"));

    const sec1 = gw._ensureSoftetherAdminSecret();
    const sec2 = gw._ensureSoftetherAdminSecret();
    assert.ok(sec1.length >= 24);
    assert.equal(sec1, sec2);
  });
});

test("12. +Hub / +Spoke Deployment Script Generator (PSK, Setup Key, Routed Subnets, Active/Active & Failover)", () => {
  withTmpDir((dir) => {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    store.updateHub({ public_endpoint: "hub1.vpn.example.com", failover_endpoints: ["hub2.vpn.example.com"], base_domain: "vpn.example.com" });

    const key = generateOneTimeSetupKey();
    assert.match(key, /^VARD-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/);

    // + HUB (active-standby failover with routed local LAN subnets)
    const hubOut = buildHubExpansionArtifacts({
      state: store.snapshot(),
      haStatus: { node_id: "hub-1", priority: 100, wg_ha_local_v4: "10.250.0.1/24", wg_ha_local_v6: "fd10:250::1/64", peers: [] },
      nodeName: "hub-frankfurt",
      publicEndpoint: "hub-fra.vpn.example.com",
      haMode: "active-standby",
      haRole: "standby",
      priority: 85,
      routedSubnets: ["10.50.0.0/24", "fd00:50::/64"],
    });
    assert.equal(hubOut.ok, true);
    assert.equal(hubOut.mode, "active-standby");
    assert.match(hubOut.setup_key, /^VARD-/);
    assert.ok(hubOut.psk.length >= 40);
    assert.match(hubOut.docker_compose_yml, /HA_MODE=active-standby/);
    assert.match(hubOut.docker_compose_yml, /HUB_LOCAL_ROUTED_SUBNETS=10\.50\.0\.0\/24,fd00:50::\/64/);
    assert.match(hubOut.docker_compose_yml, /VARDNET_INSTALL_KEY=VARD-/);
    assert.match(hubOut.portainer_stack_yml, /version: "3\.9"/);
    assert.match(hubOut.deploy_script_sh, /docker compose up -d/);

    // + SPOKE (active-active with dual-stack routed subnets)
    const spoke = store.createSpoke({ name: "hamburg-branch", lan_subnets: ["192.168.40.0/24", "fd00:40::/64"] });
    const wg = new WireGuardManager(path.join(dir, "wg"));
    const wgConf = wg.renderSpokeConfig(store.snapshot(), spoke.id);
    const spOut = buildSpokeExpansionArtifacts({
      state: store.snapshot(),
      spoke,
      wgConf,
      haMode: "active-active",
      failoverGroup: "hh-site",
      failoverRole: "A",
    });
    assert.equal(spOut.ok, true);
    assert.equal(spOut.mode, "active-active");
    assert.equal(spOut.psk, spoke.preshared_key);
    assert.match(spOut.setup_key, /^VARD-/);
    assert.match(spOut.docker_compose_yml, /SPOKE_LAN_SUBNETS=192\.168\.40\.0\/24,fd00:40::\/64/);
    assert.match(spOut.docker_compose_yml, /HUB_FAILOVER_MODE=active-active/);
    assert.match(spOut.docker_compose_yml, /SPOKE_FAILOVER_GROUP=hh-site/);
    assert.match(spOut.portainer_stack_yml, /Portainer Stack — VardNet Site Spoke/);
    assert.match(spOut.deploy_script_sh, /chmod 600 "\$\{DEPLOY_DIR\}\/wg0\.conf"/);
  });
});

test("13. Spoke LAN Known MAC Discovery (ARP/NDP) & Real Connection Tester (ICMP + TCP)", async () => {
  await new Promise((resolve, reject) => {
    const srv = net.createServer((sock) => sock.end());
    srv.listen(0, "127.0.0.1", async () => {
      try {
        const port = srv.address().port;
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-lan-"));
        try {
          const parsedV4 = parseIpNeighOutput(
            "192.168.10.25 dev eth0 lladdr AA:BB:CC:DD:EE:01 REACHABLE\n192.168.10.99 dev eth0 FAILED\n10.100.0.1 dev wg0 lladdr 11:22:33:44:55:66 REACHABLE\n",
            "ipv4"
          );
          assert.equal(parsedV4.length, 1);
          assert.equal(parsedV4[0].mac, "aa:bb:cc:dd:ee:01");

          const parsedV6 = parseIpNeighOutput("fd00:10::25 dev eth0 lladdr aa:bb:cc:dd:ee:01 router STALE\n", "ipv6");
          assert.equal(parsedV6.length, 1);

          const arp = parseProcNetArp(
            "IP address HW type Flags HW address Mask Device\n192.168.10.30 0x1 0x2 de:ad:be:ef:00:01 * eth0\n"
          );
          assert.equal(arp.length, 1);
          assert.equal(expandIpv4CidrHosts("192.168.10.0/29").length, 6);

          const mgr = new LanDeviceManager(path.join(dir, "lan-devices.json"), { lanInterface: "eth0" });
          const list1 = mgr.mergeNeighbors([...parsedV4, ...parsedV6, { ip: "127.0.0.1", family: "ipv4", dev: "eth0", mac: "02:00:00:00:00:01", state: "REACHABLE" }]);
          assert.equal(list1.length, 2);
          const dual = list1.find((d) => d.mac === "aa:bb:cc:dd:ee:01");
          assert.deepEqual(dual.ipv4, ["192.168.10.25"]);
          assert.deepEqual(dual.ipv6, ["fd00:10::25"]);

          mgr.setDeviceLabel("aa:bb:cc:dd:ee:01", "Synology NAS");
          assert.equal(mgr.listDevices().find((d) => d.mac === "aa:bb:cc:dd:ee:01").label, "Synology NAS");

          // Real TCP + ICMP probe against local loopback listener
          const tcp = await probeTcpPort("127.0.0.1", port, 1000);
          assert.equal(tcp.open, true);
          const res = await mgr.testTarget("02:00:00:00:00:01", { tcpPorts: [port] });
          assert.equal(res.ok, true);
          assert.equal(res.tcp_results[0].open, true);

          // Previously seen MAC missing from next neighbor refresh ages to CACHED (never lost)
          const list2 = mgr.mergeNeighbors([]);
          assert.equal(list2.find((d) => d.mac === "aa:bb:cc:dd:ee:01").state, "CACHED");
          assert.equal(mgr.deleteDevice("aa:bb:cc:dd:ee:01"), true);
        } finally {
          fs.rmSync(dir, { recursive: true, force: true });
        }
        srv.close(() => resolve());
      } catch (err) {
        srv.close(() => reject(err));
      }
    });
  });
});

test("14. Change Audit Log (Who/What/When/Settings Diff, Self-Healing/Metric & Configurable Retention)", () => {
  withTmpDir((dir) => {
    const diff = diffSettings(
      { mtu: 1380, public_endpoint: "hub1.old", private_key: "SECRET_OLD" },
      { mtu: 1420, public_endpoint: "hub1.new", private_key: "SECRET_NEW" }
    );
    assert.deepEqual(diff.mtu, { from: 1380, to: 1420 });
    assert.deepEqual(diff.public_endpoint, { from: "hub1.old", to: "hub1.new" });
    assert.deepEqual(diff.private_key, { from: "[REDACTED]", to: "[REDACTED]" });

    const audit = new AuditLogManager(path.join(dir, "audit.jsonl"), "hub-1", { retentionDays: 90, maxEntries: 5000 });
    // Old entry (120 days ago) should be pruned when retention is set to 30 days
    const oldTs = new Date(Date.now() - 120 * 86400 * 1000).toISOString();
    audit.append({ actor: "admin", category: "config", action: "HUB_SETTINGS_CHANGED", target: "hub-1", settings_changed: diff, ts: oldTs });
    audit.append({
      actor: "ha-selfhealing",
      category: "routing",
      action: "HA_SELFHEALING_REROUTE",
      target: "spoke-berlin",
      severity: "warn",
      settings_changed: { via_hub: { from: "hub-1", to: "hub-2" } },
    });
    const m1 = computeSpeedMetric(950, 900, 2);
    const m2 = computeSpeedMetric(120, 100, 45);
    assert.ok(m2 > m1);
    audit.append({
      actor: "speedtest-metric-engine",
      category: "metric",
      action: "SPEED_METRIC_CHANGED",
      target: "spoke:berlin",
      settings_changed: { routing_metric: { from: m1, to: m2 } },
    });

    assert.equal(audit.listEntries({ category: "metric" }).length, 1);
    assert.equal(audit.listEntries({ search: "hub-2" }).length, 1);
    assert.equal(audit.verifyChain().valid, true);

    // Apply 30-day retention -> prunes the 120-day-old entry & re-anchors hash chain cleanly
    const ret = audit.setRetention({ retention_days: 30, max_entries: 1000, actor: "admin" });
    assert.equal(ret.pruned, 1);
    assert.equal(ret.retention.retention_days, 30);
    assert.equal(audit.verifyChain().valid, true);
    assert.ok(audit.listEntries({ action: "AUDIT_RETENTION_PRUNED" }).length >= 1);
  });
});

test("15. Spoke-to-Spoke Traffic Tracer via Hub (Same-Hub wg0, Cross-Hub wg-ha, Policy & Kernel Route/Ping)", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-trace-"));
  try {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    const sA = store.createSpoke({ name: "berlin", lan_subnets: ["172.30.10.0/24", "fd00:10::/64"] });
    const sB = store.createSpoke({ name: "munich", lan_subnets: ["172.30.20.0/24", "fd00:20::/64"] });

    // Same-Hub Transit (Spoke A -> Hub-1 -> Spoke B -> Target LAN IP)
    const p1 = computeSpokeToSpokePath({
      state: store.snapshot(),
      haStatus: { node_id: "hub-1", is_active: true },
      sourceSpokeId: sA.id,
      destSpokeId: sB.id,
      destIp: "172.30.20.10",
    });
    assert.equal(p1.policy_allowed, true);
    assert.equal(p1.path_mode, "HUB_TRANSIT");
    assert.equal(p1.hops.length, 4);
    assert.equal(p1.hops[1].node, "hub-1");
    assert.equal(p1.hops[3].node, "172.30.20.10");

    // Cross-Hub Active/Active Transit (Spoke A -> Hub-1 -> wg-ha -> Hub-2 -> Spoke B)
    const p2 = computeSpokeToSpokePath({
      state: store.snapshot(),
      haStatus: { node_id: "hub-1", is_active: true },
      remoteTransitMap: { [sB.id]: { node_id: "hub-2", wg_ip_v4: "10.250.0.2" } },
      sourceSpokeId: sA.id,
      destSpokeId: sB.id,
    });
    assert.equal(p2.path_mode, "CROSS_HUB_HA_TRANSIT");
    assert.equal(p2.hops.length, 4);
    assert.equal(p2.hops[1].node, "hub-1");
    assert.equal(p2.hops[2].node, "hub-2");

    // Real Linux kernel route lookup + real ICMP ping on loopback
    const kr = await runKernelRouteGet("127.0.0.1");
    assert.equal(kr.ok, true);
    const pr = await runTracePing("127.0.0.1", 1, 1);
    assert.equal(pr.ok, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("16. Inter-Protocol Access Tester across all enabled protocols (Full Mesh & Selective Pairs)", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-xproto-"));
  try {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    store.updateOpenvpn({ enabled: true });
    store.updateSoftether({ enabled: true });
    store.updateProtocol("strongswan", { enabled: true });
    store.updateProtocol("ocserv", { enabled: true });

    const pm = new MultiProtocolManager(path.join(dir, "proto"), path.join(dir, "logs"));
    const enabled = pm.getEnabledProtocolsInfo(store.snapshot());
    assert.equal(enabled.length, 5); // wireguard + openvpn + softether + strongswan + ocserv

    // Full mesh test across all 5 enabled protocols (5 * 4 = 20 directional pairs)
    const fullRes = await pm.testInterProtocolAccess(store.snapshot());
    assert.equal(fullRes.ok, true);
    assert.equal(fullRes.summary.total_pairs, 20);
    assert.equal(fullRes.results.every((r) => r.policy_allowed === true), true);

    // Selective pairs: allow only wireguard <-> strongswan, block everything else
    store.updateInterProtocol({ enabled: true, allow_all: false, allowed_pairs: [["wireguard", "strongswan"]] });
    const selRes = await pm.testInterProtocolAccess(store.snapshot());
    const wgToSs = selRes.results.find((r) => r.source === "wireguard" && r.dest === "strongswan");
    const ovToOc = selRes.results.find((r) => r.source === "openvpn" && r.dest === "ocserv");
    assert.equal(wgToSs.policy_allowed, true);
    assert.equal(ovToOc.policy_allowed, false);
    assert.equal(ovToOc.verdict, "BLOCKED");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("17. Split-DNS (dnsmasq) Engine, Auto-MAC Records, Direct IP Host Records, Split-Forwarding & Blocklists", () => {
  withTmpDir((dir) => {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    const sp = store.createSpoke({ name: "berlin", lan_subnets: ["172.30.10.0/24", "fd00:10::/64"] });
    const dnsCfg = store.updateDns({
      enabled: true,
      local_domain: "vardnet.intern",
      upstream_servers: ["9.9.9.9", "2606:4700:4700::1111"],
      push_hub_dns_to_clients: true,
      split_domains: [{ domain: "berlin.corp", server_ip: "172.30.10.53" }],
      host_records: [{ hostname: "nas.vardnet.intern", ip: "172.30.10.20" }, { hostname: "erp", ip: "fd00:10::20" }],
      custom_blocklist: ["ads.tracker.test"],
      custom_allowlist: ["safe.tracker.test"],
    });
    assert.equal(dnsCfg.enabled, true);
    assert.match(store.getHub().dns, /10\.100\.0\.1/);

    const dm = new DnsManager(path.join(dir, "dns"), path.join(dir, "logs"));
    const fakeLanCache = { [sp.id]: { devices: [{ mac: "aa:bb:cc:dd:ee:01", label: "Synology NAS", ipv4: ["172.30.10.50"], ipv6: ["fd00:10::50"] }] } };
    const { conf, records } = dm.renderDnsmasqConf(store.snapshot(), fakeLanCache);

    assert.match(conf, /server=\/berlin\.corp\/172\.30\.10\.53/);
    assert.match(conf, /server=\/safe\.tracker\.test\/#/);
    assert.match(conf, /address=\/ads\.tracker\.test\/0\.0\.0\.0/);
    assert.ok(records.some((r) => r.hostname === "berlin.vardnet.intern" && r.ip === sp.tunnel_ip_v4));
    assert.ok(records.some((r) => r.hostname === "synology-nas.berlin.vardnet.intern" && r.ip === "172.30.10.50"));
    assert.ok(records.some((r) => r.hostname === "nas.vardnet.intern" && r.ip === "172.30.10.20"));
    assert.ok(records.some((r) => r.hostname === "erp.vardnet.intern" && r.ip === "fd00:10::20"));

    const parsed = parseBlocklistText("# comment\n0.0.0.0 doubleclick.net\n127.0.0.1 localhost\n*.malware.bad\n");
    assert.equal(parsed.has("doubleclick.net"), true);
    assert.equal(parsed.has("malware.bad"), true);
    assert.equal(parsed.has("localhost"), false);
  });
});

test("18. Live Traffic Time-Series Collector & Linux tc/HTB QoS Plan (Priority Control + Spoke/Protocol Limits)", () => {
  withTmpDir((dir) => {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    const sp = store.createSpoke({ name: "berlin", lan_subnets: ["172.30.10.0/24"] });
    store.updateQos({
      enabled: true,
      prioritize_control: true,
      retention_days: 7,
      spoke_limits: { [sp.id]: { enabled: true, download_mbps: 100, priority: "high" } },
      protocol_limits: { openvpn: { enabled: true, rate_mbps: 50, priority: "low" } },
    });

    const qm = new QosTrafficManager({
      historyPath: path.join(dir, "traffic.jsonl"),
      getStateFn: () => store.snapshot(),
      getTelemetryFn: () => ({ [sp.public_key]: { rx_bytes: 1000000, tx_bytes: 500000 } }),
    });
    const plan = qm.buildTcPlan(store.snapshot()).map((a) => a.join(" "));
    assert.ok(plan.some((c) => c.includes("htb default 30")));
    assert.ok(plan.some((c) => c.includes("classid 1:10") && c.includes("prio 0"))); // Control/DNS/SSH/ICMP priority
    assert.ok(plan.some((c) => c.includes("rate 100mbit") && c.includes("prio 1"))); // Spoke berlin
    assert.ok(plan.some((c) => c.includes("dev tun0") && c.includes("rate 50mbit"))); // OpenVPN cap

    const nowSec = Math.floor(Date.now() / 1000);
    qm.appendSample({ ts: nowSec - 10 * 86400, rx_mbps: 99, tx_mbps: 88, spokes: {} }, 7); // stale (>7d)
    qm.appendSample({ ts: nowSec - 120, rx_mbps: 42.5, tx_mbps: 18.2, spokes: { [sp.id]: { rx_mbps: 42.5, tx_mbps: 18.2 } } }, 7);
    qm.appendSample({ ts: nowSec - 30, rx_mbps: 85.0, tx_mbps: 31.4, spokes: { [sp.id]: { rx_mbps: 85.0, tx_mbps: 31.4 } } }, 7);
    assert.equal(qm.pruneHistory(7), 1);

    const hist = qm.queryHistory({ timeframe: "1h", target: sp.id });
    assert.equal(hist.count, 2);
    assert.equal(hist.peak_rx_mbps, 85.0);
    assert.equal(hist.peak_tx_mbps, 31.4);
  });
});

test("19. FRRouting Dual-Stack (BGP + OSPF + OSPF6 + BFD), Prefix-List Leak Guard & Router Exports", () => {
  withTmpDir((dir) => {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    const frr = new FrrManager(path.join(dir, "frr"));
    frr.updateConfig(
      {
        enabled: true,
        router_id: "10.100.0.1",
        local_asn: 65100,
        bgp_enabled: true,
        ospf_enabled: true,
        ospf6_enabled: true,
        bfd_enabled: true,
        allow_default_route: false,
        bgp_neighbors: [
          { ip: "10.100.0.2", remote_asn: 65101, password_md5: "BgpSecret2026", description: "Berlin-OPNsense" },
          { ip: "fd10:100::2", remote_asn: 65101, description: "Berlin-V6" },
        ],
      },
      store.snapshot()
    );
    const conf = frr.renderFrrConf(store.snapshot());
    assert.match(conf, /ip prefix-list VARDNET-NO-DEFAULT seq 5 deny 0\.0\.0\.0\/0/);
    assert.match(conf, /ipv6 prefix-list VARDNET-NO-DEFAULT6 seq 5 deny ::\/0/);
    assert.match(conf, /profile vardnet-fast/);
    assert.match(conf, /router bgp 65100/);
    assert.match(conf, /neighbor 10\.100\.0\.2 password BgpSecret2026/);
    assert.match(conf, /neighbor 10\.100\.0\.2 prefix-list VARDNET-NO-DEFAULT in/);
    assert.match(conf, /router ospf6/);

    for (const vendor of ["opnsense", "pfsense", "udm"]) {
      const exp = frr.renderRouterPeerExport(store.snapshot(), vendor);
      assert.ok(exp.content.includes("65100"));
    }
  });
});

test("20. Production Hardening (AuthRateLimiter, Atomic Custom Cert Validation & Cryptographic HA_SYNC_TOKEN)", () => {
  const rl = new AuthRateLimiter({ maxAttempts: 3, windowMs: 60000 });
  assert.equal(rl.check("198.51.100.10").allowed, true);
  rl.recordFailure("198.51.100.10");
  rl.recordFailure("198.51.100.10");
  const blocked = rl.recordFailure("198.51.100.10");
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec >= 1);
  rl.reset("198.51.100.10");
  assert.equal(rl.check("198.51.100.10").allowed, true);

  withTmpDir((dir) => {
    assert.throws(() =>
      installCustomCert("-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----", "-----BEGIN PRIVATE KEY-----\nINVALID\n-----END PRIVATE KEY-----", "", dir)
    );
    assert.equal(fs.existsSync(path.join(dir, "server.crt")), false);
  });

  delete process.env.HA_SYNC_TOKEN;
  const ha = new HAManager({ getStateFn: () => ({}), applySyncFn: () => {} });
  assert.ok(ha.sharedToken.length >= 48);
  assert.notEqual(ha.sharedToken, "change-me-ha-token");
});

test("21. Refined Setup PSK + WG Hub Network + Routes/FW Push, Regression Check (10 Invariants) & 14-Day GitHub Update Checker", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-reg-"));
  try {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    store.createSpoke({ name: "berlin", lan_subnets: ["172.30.10.0/24", "fd00:10::/64"] });

    // Refined Hub expansion includes wg_network_conf (256-bit PSK) + routes_firewall_sh
    const hubExp = buildHubExpansionArtifacts({
      state: store.snapshot(),
      haStatus: { node_id: "hub-1", priority: 100, wg_ha_local_v4: "10.250.0.1/24", wg_ha_local_v6: "fd10:250::1/64", peers: [] },
      nodeName: "hub-2",
      routedSubnets: ["10.80.0.0/24"],
    });
    assert.match(hubExp.wg_network_conf, /PresharedKey =/);
    assert.match(hubExp.routes_firewall_sh, /ip -4 route replace 172\.30\.10\.0\/24/);
    assert.match(hubExp.routes_firewall_sh, /WG_SPOKE_FWD6/);
    assert.match(hubExp.deploy_script_sh, /apply-routes-firewall\.sh/);

    // Regression Check (10 invariants)
    const audit = new AuditLogManager(path.join(dir, "audit.jsonl"), "hub-1");
    const reg = new RegressionCheckManager(path.join(dir, "regression.json"));
    const regRes = reg.run({
      state: store.snapshot(),
      haStatus: { node_id: "hub-1", ha_mode: "active-active", has_quorum: true, cluster_size: 1, reachable_nodes: 1 },
      pqcConfig: { mode: "pqc-full", configured_groups: "MLKEM1024:SecP384r1MLKEM1024" },
      auditChain: audit.verifyChain(),
      strictHostChecks: false,
    });
    assert.equal(regRes.total, 10);
    assert.equal(regRes.ok, true);

    // 14-Day GitHub Release Update Checker
    assert.equal(compareVersions("2026.25.0.0", "2026.24.0.0") > 0, true);
    assert.equal(compareVersions("v2026.25.0.0", "2026.25.0.0"), 0);
    const upd = new UpdateCheckManager({ storePath: path.join(dir, "upd.json"), currentVersion: "2026.24.0.0", intervalDays: 14 });
    assert.equal(upd.isDue(), true);
    const st = await upd.checkNow(async () => ({
      ok: true,
      status: 200,
      json: async () => ({ tag_name: "v2026.25.0.0", name: "v2026.25.0.0 - Cindro Cikonio", html_url: "https://github.com/itmkoeln/vardnet/releases/tag/v2026.25.0.0" }),
    }));
    assert.equal(st.update_available, true);
    assert.equal(st.latest_version, "2026.25.0.0");
    assert.equal(st.interval_days, 14);
    assert.equal(upd.isDue(), false); // not due again for 14 days
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("22. Internet-Facing Security Hardening (Random SESSION_SECRET, CSRF, SSRF, dig Injection, Log Allowlist, PBKDF2 Cap & Zero Inline onclick)", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-sec-"));
  try {
    // C1: Random persistent SESSION_SECRET (not derived from default password)
    const sec1 = loadOrCreateSessionSecret(dir, "");
    const sec2 = loadOrCreateSessionSecret(dir, "");
    assert.equal(sec1, sec2);
    assert.equal(sec1.length, 64);

    // Async PBKDF2 roundtrip
    const h = await hashPasswordAsync("SuperSecretPQC2026!");
    assert.equal(await verifyPasswordAsync("SuperSecretPQC2026!", h), true);
    assert.equal(await verifyPasswordAsync("WrongPassword!", h), false);

    // M2: CSRF Origin & Sec-Fetch-Site verification
    assert.equal(verifyCsrfRequest({ method: "POST", headers: { host: "hub.example.com", origin: "https://evil.com" } }).ok, false);
    assert.equal(verifyCsrfRequest({ method: "POST", headers: { host: "hub.example.com", "sec-fetch-site": "cross-site" } }).ok, false);
    assert.equal(verifyCsrfRequest({ method: "POST", headers: { host: "hub.example.com", origin: "https://hub.example.com", "sec-fetch-site": "same-origin" } }).ok, true);

    // H3: Webhook SSRF Guard (blocks loopback, metadata, and RFC1918 by default; allows RFC1918 with opt-in)
    assert.equal((await validateWebhookUrl("http://127.0.0.1:8000/api/status", { resolveDns: false })).ok, false);
    assert.equal((await validateWebhookUrl("https://169.254.169.254/latest/meta-data/", { resolveDns: false })).ok, false);
    assert.equal((await validateWebhookUrl("https://192.168.1.50/hook", { allowPrivate: false, resolveDns: false })).ok, false);
    assert.equal((await validateWebhookUrl("https://192.168.1.50/hook", { allowPrivate: true, resolveDns: false })).ok, true);
    assert.equal((await validateWebhookUrl("https://127.0.0.1/hook", { allowPrivate: true, resolveDns: false })).ok, false);

    // C4: dig argument injection rejected
    const dns = new DnsManager(path.join(dir, "dns"), path.join(dir, "logs"));
    await assert.rejects(() => dns.testQuery({ query: "-f/data/state.json" }), /Invalid query/);

    // M4: Backup KDF iterations upper bound prevents CPU DoS
    const enc = encryptBackupBundle({ test: 1 }, "VeryStrongPassphrase2026!");
    enc.iterations = 99999999;
    assert.throws(() => decryptBackupBundle(enc, "VeryStrongPassphrase2026!"), /Invalid backup KDF iterations/);

    // M5: Certbot domain & process log allowlist
    assert.throws(() => issueCertbotCert("../etc/passwd", "admin@example.com"), /Invalid domain/);
    const pm = new MultiProtocolManager(path.join(dir, "p"), path.join(dir, "logs"));
    assert.throws(() => pm.readLogs("../state"), /Unknown process log/);

    // H4: Zero inline onclick= handlers in Hub & Spoke UI
    const hubJs = fs.readFileSync(path.resolve("hub/app/static/app.js"), "utf8");
    const spokeJs = fs.readFileSync(path.resolve("spoke/app/static/app.js"), "utf8");
    assert.equal(/onclick=/i.test(hubJs), false);
    assert.equal(/onclick=/i.test(spokeJs), false);

    // R1-R4: Spoke UI uses encrypted export, no SYS_MODULE in Portainer/Deploy, TCP relay caps & FRR newline strip
    assert.match(spokeJs, /\/api\/config\/export-encrypted/);
    assert.equal(/SYS_MODULE/.test(fs.readFileSync(path.resolve("portainer/vardnet-hub-stack.yml"), "utf8")), false);
    assert.equal(/SYS_MODULE/.test(fs.readFileSync(path.resolve("hub/app/deploy_generator.mjs"), "utf8")), false);
    const relay = new HubTCPObfuscationServer();
    assert.notEqual(relay.secret, "vardnet-obfs-default-key");
    assert.equal(MAX_RELAY_CLIENTS, 128);
    assert.equal(MAX_RELAY_RECV_BUF, 256 * 1024);
    const frr = new FrrManager(path.join(dir, "frr"));
    const fcfg = frr.updateConfig({ ospf_area: "0.0.0.0\nrouter bgp 99999", bgp_neighbors: [{ ip: "10.100.0.2", remote_asn: 65102, description: "peer\nmalicious", password_md5: "sec\nret" }] });
    assert.equal(fcfg.ospf_area, "0.0.0.0");
    assert.equal(fcfg.bgp_neighbors[0].description.includes("\n"), false);
    assert.equal(fcfg.bgp_neighbors[0].password_md5.includes("\n"), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("23. Automatic Post-Quantum WireGuard PSK Rotation (Rosenpass-Style Live Push + Offline Lockout Guard)", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-pskrot-"));
  try {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    const spOnline = store.createSpoke({ name: "online-site", lan_subnets: ["172.31.10.0/24"] });
    const spOffline = store.createSpoke({ name: "offline-site", lan_subnets: ["172.31.20.0/24"] });
    const origOnlinePsk = spOnline.preshared_key;
    const origOfflinePsk = spOffline.preshared_key;

    store.updatePskRotation({ enabled: true, interval_hours: 1, push_live_to_spokes: true, rotate_on_push_failure: false });
    let synced = 0;
    const rot = new PskRotationManager({
      storePath: path.join(dir, "psk-meta.json"),
      getStateFn: () => store.snapshot(),
      rotateSpokeFn: (sid, opts) => store.rotateSpokeKeys(sid, opts),
      pushSpokeBundleFn: async (sid) => (sid === spOnline.id ? { ok: true } : { ok: false, error: "Spoke unreachable" }),
      renderSpokeBundleFn: (snap, sid) => ({ spoke_id: sid, wg_conf: "mock-conf" }),
      generatePskFn: generatePsk,
      syncWireguardFn: () => { synced++; },
    });

    assert.equal(rot.isDue(), true);
    const res = await rot.runCycle({ forceAll: true, actor: "test" });
    assert.equal(res.ok, true);
    assert.equal(res.rotated_count, 1);
    assert.equal(synced, 1);
    assert.notEqual(store.getSpoke(spOnline.id).preshared_key, origOnlinePsk);
    assert.equal(store.getSpoke(spOffline.id).preshared_key, origOfflinePsk); // Offline lockout guard worked!
    assert.equal(res.results.find((r) => r.spoke_id === spOffline.id).status, "SKIPPED_OFFLINE");
    assert.equal(rot.isDue(), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("24. Granular L3/L4 Firewall Rule Editor, Site-Group Tenant Isolation & 5-Tuple Policy Evaluator", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-fw-"));
  try {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    store.upsertSiteGroup({ name: "prod", isolated: true, allowed_groups: [] });
    store.upsertSiteGroup({ name: "dmz", isolated: true, allowed_groups: [] });
    const spProd = store.createSpoke({ name: "berlin-prod", site_group: "prod", lan_subnets: ["172.30.10.0/24", "fd00:10::/64"] });
    const spDmz = store.createSpoke({ name: "munich-dmz", site_group: "dmz", lan_subnets: ["172.30.20.0/24", "fd00:20::/64"] });

    // Explicit L4 rule: ALLOW HTTPS (TCP 443) from prod -> dmz, DROP SSH (TCP 22)
    store.createFirewallRule({ name: "Allow HTTPS", priority: 10, action: "ACCEPT", protocol: "tcp", source: "group:prod", destination: `spoke:${spDmz.id}`, dport: "443" });
    store.createFirewallRule({ name: "Drop SSH", priority: 20, action: "DROP", protocol: "tcp", source: "any", destination: "any", dport: "22", log_drops: true });

    const snap = store.snapshot();
    assert.equal(siteGroupsCanCommunicate("prod", "dmz", snap.site_groups), false);
    assert.equal(siteGroupsCanCommunicate("prod", "prod", snap.site_groups), true);

    // 5-tuple evaluations
    const r443 = evaluatePacket({ state: snap, srcIp: "172.30.10.5", dstIp: "172.30.20.10", protocol: "tcp", dport: 443 });
    assert.equal(r443.action, "ACCEPT");
    assert.equal(r443.matched_by, "FIREWALL_RULE");

    const r22 = evaluatePacket({ state: snap, srcIp: "172.30.10.5", dstIp: "172.30.20.10", protocol: "tcp", dport: 22 });
    assert.equal(r22.action, "DROP");
    assert.equal(r22.matched_by, "FIREWALL_RULE");

    // Unmatched port 8080 falls through to Site-Group Isolation DROP
    const r8080 = evaluatePacket({ state: snap, srcIp: "172.30.10.5", dstIp: "172.30.20.10", protocol: "tcp", dport: 8080 });
    assert.equal(r8080.action, "DROP");
    assert.equal(r8080.matched_by, "SITE_GROUP_ISOLATION");

    // iptables & ip6tables plan generated with both L4 rules & tenant isolation drops
    const plan = renderIptablesPlan(snap);
    assert.ok(plan.v4Rules.length >= 4);
    assert.ok(plan.v6Rules.length >= 4);
    assert.ok(plan.v4Rules.some((r) => r.includes("--dport") && r.includes("443") && r.includes("ACCEPT")));
    assert.ok(plan.v4Rules.some((r) => r.includes("LOG")));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("25. Self-Service Client Portal Ownership Isolation & Safe Live Packet Monitor BPF Filter", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-portal-"));
  try {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    store.createRoamingClient({ name: "alice-laptop", owner_username: "alice" });
    store.createRoamingClient({ name: "bob-laptop", owner_username: "bob" });
    store.addSoftetherUser("alice", "AlicePass2026!");
    store.addSoftetherUser("bob", "BobPass2026!");

    const snap = store.snapshot();
    const aliceOwned = getUserOwnedProfiles(snap, "alice");
    assert.equal(aliceOwned.wireguard.length, 1);
    assert.equal(aliceOwned.wireguard[0].name, "alice-laptop");
    assert.equal(aliceOwned.softether.length, 1);
    assert.equal(aliceOwned.softether[0].username, "alice");
    assert.equal(aliceOwned.wireguard.some((c) => c.name === "bob-laptop"), false);

    // Safe BPF filter builder & injection rejection
    assert.equal(buildSafeBpfFilter({ hostIp: "10.100.0.2", protocol: "tcp", port: 443 }), "host 10.100.0.2 and tcp and port 443");
    assert.throws(() => buildSafeBpfFilter({ hostIp: "10.100.0.2; rm -rf /" }), /Invalid host IP/);
    assert.throws(() => buildSafeBpfFilter({ protocol: "evil" }), /Invalid protocol/);
    assert.throws(() => buildSafeBpfFilter({ port: 99999 }), /Invalid port/);

    // tcpdump line parser
    const parsed = parseTcpdumpLine("22:10:01.123456 IP 10.100.0.2.51234 > 10.100.0.1.443: Flags [S], seq 1, length 60");
    assert.equal(parsed.proto, "TCP");
    assert.equal(parsed.src, "10.100.0.2.51234");
    assert.equal(parsed.length, 60);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("26. Multi-Node Stress & Failover Suite Report Formatting & Invariant Aggregation", () => {
  const md = formatStressReport({
    version: "2026.30.0.0",
    startedAt: "2026-12-29T22:00:00Z",
    finishedAt: "2026-12-29T22:00:25Z",
    durationSec: 25.0,
    metrics: { hubFailoverMs: 1200, hubRecoveryMs: 2400, pingV4Ms: 0.45, pingV6UlaMs: 0.52, regressionSummary: "10/10 PASS" },
    checks: [
      { phase: "BOOT", name: "5-Node Cluster Up", ok: true, detail: "OK" },
      { phase: "HA-FAILOVER", name: "Kill Hub #1 -> Hub #2 Active", ok: true, detail: "1200 ms" },
    ],
  });
  assert.match(md, /v2026\.30\.0\.0/);
  assert.match(md, /2\/2 PASSED/);
  assert.match(md, /1200 ms/);
  assert.match(md, /10\/10 PASS/);
});

test("27. Optional Post-Quantum WireGuard KEM-Daemon (ML-KEM-1024 + ML-DSA-87 + HKDF-SHA512)", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-pqc-kem-test-"));
  try {
    // 100% optional by default
    const def = defaultPqcKemConfig();
    assert.equal(def.enabled, false);
    assert.equal(def.port, 51829);

    // HKDF-SHA512 produces exact 44-char base64 256-bit WireGuard PSK
    const psk1 = deriveWgPskFromKem(Buffer.alloc(32, 0x42), "ctx-1");
    const psk2 = deriveWgPskFromKem(Buffer.alloc(32, 0x42), "ctx-1");
    const psk3 = deriveWgPskFromKem(Buffer.alloc(32, 0x42), "ctx-2");
    assert.equal(psk1, psk2);
    assert.notEqual(psk1, psk3);
    assert.equal(Buffer.from(psk1, "base64").length, 32);

    // Full OpenSSL 3.5 ML-KEM-1024 + ML-DSA-87 cryptographic handshake when OpenSSL 3.5+ is present
    const daemon = new PqcKemDaemon({ identityDir: path.join(dir, "id"), nodeId: "hub-test" });
    try {
      const sc = daemon.runSelfCheckHandshake();
      assert.equal(sc.ok, true);
      assert.equal(sc.ciphertext_bytes, 1568); // FIPS 203 ML-KEM-1024 ciphertext length
      assert.equal(sc.signature_bytes, 4627);  // FIPS 204 ML-DSA-87 signature length
      assert.equal(verifyMlDsa87(daemon.identity.dsaPubPem, Buffer.from("tampered"), Buffer.alloc(64).toString("base64")), false);
    } catch (e) {
      // Older CI host OpenSSL (<3.5) without ML-KEM-1024 provider: skip only the OpenSSL 3.5 binary call
      assert.match(String(e.message || e), /unknown algorithm|unsupported|not found|Command failed/i);
    } finally {
      await daemon.stop();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("28. Site-to-Site IPsec (strongSwan IKEv2/XFRM) Config Rendering & Hardware Router Vendor Exports", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-s2s-"));
  try {
    const store = new StateStore(path.join(dir, "state.json"), generateKeypair, generatePsk);
    store.createSpoke({ name: "berlin", lan_subnets: ["172.30.10.0/24", "fd00:10::/64"] });
    const tun = store.createIpsecS2s({
      name: "branch-fg",
      remote_host: "203.0.113.25",
      remote_ts: "192.168.40.0/24, fd00:40::/64",
      vendor: "fortigate",
      dpd_delay_sec: 25,
    });
    assert.ok(tun.psk.length >= 24);
    assert.deepEqual(tun.remote_ts, ["192.168.40.0/24", "fd00:40::/64"]);

    const snap = store.snapshot();
    const conf = renderSwanctlS2sConf(snap);
    assert.match(conf, /version = 2/);
    assert.match(conf, /remote_addrs = 203\.0\.113\.25/);
    assert.match(conf, /192\.168\.40\.0\/24/);
    assert.match(conf, /172\.30\.10\.0\/24/);
    assert.match(conf, /dpd_delay = 25s/);

    const fg = renderVendorExport(snap, tun, "fortigate");
    assert.match(fg.content, /config vpn ipsec phase1-interface/);
    assert.match(fg.content, /set ike-version 2/);
    const opn = renderVendorExport(snap, tun, "opnsense");
    assert.match(opn.content, /OPNSENSE/);
    const fb = renderVendorExport(snap, tun, "fritzbox");
    assert.match(fb.content, /FRITZ!Box/);
    const aws = renderVendorExport(snap, tun, "aws");
    assert.match(aws.content, /AWS VPN Gateway/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("29. WireGuard TLS 1.3 + ML-KEM-1024 Stealth Tunneling & Anti-Active-Probing Decoy HTTP", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-stealth-"));
  const secret = "super-secret-stealth-key-2026";
  const keyBuf = deriveRelayKey(secret);
  const pre = buildStealthPreamble(secret);
  assert.equal(verifyStealthPreamble(pre, keyBuf).ok, true);
  assert.equal(verifyStealthPreamble(Buffer.from("GET / HTTP/1.1\r\n\r\n"), keyBuf).ok, false);
  // Anti-replay: timestamp 10 minutes in the past must fail
  const stale = buildStealthPreamble(secret, Math.floor(Date.now() / 1000) - 600);
  assert.equal(verifyStealthPreamble(stale, keyBuf).ok, false);

  // Generate ephemeral self-signed TLS cert with openssl
  const certPath = path.join(dir, "srv.crt");
  const keyPath = path.join(dir, "srv.key");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-days", "1", "-subj", "/CN=status.vardnet.local",
    "-keyout", keyPath, "-out", certPath,
  ], { stdio: "ignore" });

  // Local UDP echo socket simulating WireGuard wg0
  const udpEcho = dgram.createSocket("udp4");
  await new Promise((resolve) => udpEcho.bind(0, "127.0.0.1", resolve));
  const wgPort = udpEcho.address().port;
  udpEcho.on("message", (msg, rinfo) => {
    udpEcho.send(Buffer.concat([Buffer.from("WG-ECHO:"), msg]), rinfo.port, rinfo.address);
  });

  const srv = new HubTCPObfuscationServer();
  try {
    await srv.apply({
      enabled: true,
      mode: "tls13-stealth",
      port: 0,
      secret,
      decoy_host: "edge.vardnet.test",
      wgPort,
      certPath,
      keyPath,
      host: "127.0.0.1",
    });
    const listenPort = srv._server.address().port;
    assert.equal(srv.status().active_mode, "tls13-stealth");

    // 1. Active DPI/HTTP Probe must receive realistic HTTP/1.1 200 OK decoy page
    const probeResp = await new Promise((resolve, reject) => {
      const sock = tls.connect({ host: "127.0.0.1", port: listenPort, rejectUnauthorized: false }, () => {
        sock.write("GET / HTTP/1.1\r\nHost: edge.vardnet.test\r\n\r\n");
      });
      let out = "";
      sock.on("data", (d) => { out += d.toString("utf8"); });
      sock.on("end", () => resolve(out));
      sock.on("error", reject);
    });
    assert.match(probeResp, /^HTTP\/1\.1 200 OK/);
    assert.match(probeResp, /Server: nginx/);
    assert.match(probeResp, /edge\.vardnet\.test/);
    assert.equal(srv.status().decoy_responses, 1);

    // 2. Authenticated TLS 1.3 Stealth Client receives VN-OK\n and tunnels WireGuard UDP frame
    const wgReply = await new Promise((resolve, reject) => {
      const sock = tls.connect({ host: "127.0.0.1", port: listenPort, rejectUnauthorized: false }, () => {
        assert.equal(sock.getProtocol(), "TLSv1.3");
        const payload = Buffer.from("wg-handshake-init-packet");
        const hdr = Buffer.alloc(6);
        hdr.writeUInt32BE(1, 0);
        hdr.writeUInt16BE(payload.length, 4);
        sock.write(Buffer.concat([buildStealthPreamble(secret), hdr, payload]));
      });
      let buf = Buffer.alloc(0);
      sock.on("data", (d) => {
        buf = Buffer.concat([buf, d]);
        if (buf.length >= 6 + 6) {
          const ack = buf.subarray(0, 6).toString("ascii");
          assert.equal(ack, "VN-OK\n");
          const len = buf.readUInt16BE(6 + 4);
          if (buf.length >= 12 + len) {
            const respPayload = buf.subarray(12, 12 + len).toString("utf8");
            sock.destroy();
            resolve(respPayload);
          }
        }
      });
      sock.on("error", reject);
    });
    assert.equal(wgReply, "WG-ECHO:wg-handshake-init-packet");
    assert.equal(srv.status().authenticated_sessions, 1);
  } finally {
    await srv.stop();
    try { udpEcho.close(); } catch { /* ignore */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("30. End-to-End Spoke <-> Hub TLS 1.3 + ML-KEM-1024 Stealth Tunnel, Wrong-Key Rejection & Auto-Reconnect", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vardnet-spoke-stealth-"));
  const secret = "spoke-hub-stealth-shared-secret-2026";
  const certPath = path.join(dir, "hub.crt");
  const keyPath = path.join(dir, "hub.key");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-nodes", "-days", "1", "-subj", "/CN=hub-stealth.vardnet.local",
    "-keyout", keyPath, "-out", certPath,
  ], { stdio: "ignore" });

  // Mock Hub wg0 UDP echo socket
  const hubWg = dgram.createSocket("udp4");
  await new Promise((r) => hubWg.bind(0, "127.0.0.1", r));
  const hubWgPort = hubWg.address().port;
  hubWg.on("message", (msg, rinfo) => {
    hubWg.send(Buffer.concat([Buffer.from("HUB-WG0:"), msg]), rinfo.port, rinfo.address);
  });

  // Mock Spoke wg0 UDP socket
  const spokeWg = dgram.createSocket("udp4");
  await new Promise((r) => spokeWg.bind(0, "127.0.0.1", r));

  const hubSrv = new HubTCPObfuscationServer();
  const spokeCli = new SpokeTlsStealthClient({ reconnectBaseMs: 80, reconnectMaxMs: 250 });
  const badCli = new SpokeTlsStealthClient({ reconnectBaseMs: 5000, reconnectMaxMs: 5000 });

  const waitFor = async (fn, timeoutMs = 3000) => {
    const t0 = Date.now();
    while (Date.now() - t0 < timeoutMs) {
      if (fn()) return true;
      await new Promise((r) => setTimeout(r, 25));
    }
    return false;
  };

  try {
    await hubSrv.apply({
      enabled: true,
      mode: "tls13-stealth",
      port: 0,
      secret,
      decoy_host: "hub-stealth.vardnet.local",
      wgPort: hubWgPort,
      certPath,
      keyPath,
      host: "127.0.0.1",
    });
    const hubPort = hubSrv._server.address().port;

    // 1. Connect valid SpokeTlsStealthClient -> HubTCPObfuscationServer
    await spokeCli.apply({
      enabled: true,
      mode: "tls13-stealth",
      remote_host: "127.0.0.1",
      remote_port: hubPort,
      local_udp_port: 0,
      sni: "hub-stealth.vardnet.local",
      secret,
      allow_insecure: true,
    });
    assert.equal(await waitFor(() => spokeCli.status().connected === true), true);
    assert.equal(spokeCli.status().negotiated_protocol, "TLSv1.3");

    // 2. Bidirectional UDP packet roundtrip through TLS 1.3 Stealth Tunnel
    const reply = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("UDP roundtrip timed out")), 3000);
      spokeWg.once("message", (msg) => { clearTimeout(timer); resolve(msg.toString("utf8")); });
      spokeWg.send(Buffer.from("SPOKE-WG0-PING"), spokeCli.status().local_udp_port, "127.0.0.1");
    });
    assert.equal(reply, "HUB-WG0:SPOKE-WG0-PING");
    assert.ok(spokeCli.status().tx_packets >= 1);
    assert.ok(spokeCli.status().rx_packets >= 1);

    // 3. Wrong-key Spoke client is rejected with decoy HTTP and never connects
    await badCli.apply({
      enabled: true,
      mode: "tls13-stealth",
      remote_host: "127.0.0.1",
      remote_port: hubPort,
      local_udp_port: 0,
      secret: "wrong-key",
      allow_insecure: true,
    });
    assert.equal(await waitFor(() => hubSrv.status().decoy_responses >= 1 && Boolean(badCli.status().last_error)), true);
    assert.equal(badCli.status().connected, false);
    await badCli.stop();

    // 4. Simulate Hub restart -> Spoke auto-reconnects automatically
    await hubSrv.stop();
    assert.equal(await waitFor(() => spokeCli.status().connected === false), true);
    await hubSrv.apply({
      enabled: true,
      mode: "tls13-stealth",
      port: hubPort,
      secret,
      decoy_host: "hub-stealth.vardnet.local",
      wgPort: hubWgPort,
      certPath,
      keyPath,
      host: "127.0.0.1",
    });
    assert.equal(await waitFor(() => spokeCli.status().connected === true && spokeCli.status().reconnect_count >= 1), true);
  } finally {
    await badCli.stop();
    await spokeCli.stop();
    await hubSrv.stop();
    try { spokeWg.close(); } catch { /* ignore */ }
    try { hubWg.close(); } catch { /* ignore */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("31. OIDC / OAuth2 SSO (PKCE S256, RS256 JWKS id_token Verification, Group->Role Mapping & SSRF Guard)", async () => {
  const crypto = await import("node:crypto");
  const pkce = buildPkcePair();
  assert.equal(pkce.code_challenge_method, "S256");
  assert.ok(pkce.code_verifier.length >= 43);
  assert.notEqual(pkce.code_verifier, pkce.code_challenge);

  // SSRF metadata block
  assert.throws(() => validateOidcIssuerUrl("http://169.254.169.254/latest/meta-data"), /metadata/i);
  assert.equal(validateOidcIssuerUrl("https://auth.example.com/application/o/vardnet/"), "https://auth.example.com/application/o/vardnet");

  // Generate real RSA-2048 keypair and export JWK
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pubJwk = { ...publicKey.export({ format: "jwk" }), kid: "key-2026", use: "sig", alg: "RS256" };
  const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const signJwt = (payload) => {
    const hdr = b64u({ alg: "RS256", typ: "JWT", kid: "key-2026" });
    const bod = b64u(payload);
    const sig = crypto.sign("RSA-SHA256", Buffer.from(`${hdr}.${bod}`, "ascii"), privateKey).toString("base64url");
    return `${hdr}.${bod}.${sig}`;
  };

  const validToken = signJwt({
    iss: "https://auth.example.com",
    sub: "u-42",
    aud: "vardnet-hub",
    exp: now + 300,
    iat: now,
    nonce: "nonce-xyz",
    preferred_username: "thomas",
    groups: ["vardnet-admins", "vpn-users"],
  });
  const verified = verifyIdTokenJwt(validToken, {
    jwks: { keys: [pubJwk] },
    issuer: "https://auth.example.com",
    clientId: "vardnet-hub",
    expectedNonce: "nonce-xyz",
    nowSec: now,
  });
  assert.equal(verified.preferred_username, "thomas");
  assert.equal(mapClaimsToRole(verified, { group_claim: "groups", admin_groups: ["vardnet-admins"] }), "admin");
  assert.equal(mapClaimsToRole({ groups: ["vardnet-operators"] }, { group_claim: "groups", admin_groups: ["vardnet-admins"], operator_groups: ["vardnet-operators"] }), "operator");
  assert.equal(mapClaimsToRole({ groups: ["random"] }, { default_role: "viewer" }), "viewer");

  // Wrong nonce & tampered signature must fail
  assert.throws(() => verifyIdTokenJwt(validToken, { jwks: { keys: [pubJwk] }, issuer: "https://auth.example.com", clientId: "vardnet-hub", expectedNonce: "wrong-nonce", nowSec: now }), /nonce/i);
  const tampered = validToken.slice(0, -4) + "AAAA";
  assert.throws(() => verifyIdTokenJwt(tampered, { jwks: { keys: [pubJwk] }, issuer: "https://auth.example.com", clientId: "vardnet-hub", expectedNonce: "nonce-xyz", nowSec: now }), /signature/i);
});
