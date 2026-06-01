"use strict";

const state = { fileName: "fortinet-config", report: null, activeVdom: "root" };

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => Array.from(document.querySelectorAll(selector));

const sectionMap = {
  global: "system global",
  ha: "system ha",
  interfaces: "system interface",
  virtualSwitches: "system virtual-switch",
  policies: "firewall policy",
  phase1: "vpn ipsec phase1-interface",
  phase2: "vpn ipsec phase2-interface",
  firewallAddress: "firewall address",
  firewallAddress6: "firewall address6",
  firewallAddrgrp: "firewall addrgrp",
  serviceCustom: "firewall service custom",
  serviceGroup: "firewall service group",
  userGroup: "user group",
  sslPortal: "vpn ssl web portal",
  sslSettings: "vpn ssl settings",
  certCa: "vpn certificate ca",
  certLocal: "vpn certificate local",
  firewallVip: "firewall vip",
  firewallVipgrp: "firewall vipgrp",
  routerStatic: "router static",
  sdwan: "system sdwan",
};

const visualizedSections = new Set(Object.values(sectionMap));

function tokenize(value) {
  const tokens = [];
  const re = /"([^"]*)"|(\S+)/g;
  let match;
  while ((match = re.exec(value)) !== null) tokens.push(match[1] ?? match[2]);
  return tokens;
}

function readSet(line) {
  const match = line.match(/^\s*set\s+(\S+)\s*(.*)$/);
  if (!match) return null;
  return { key: match[1], value: tokenize(match[2]) };
}

function findSection(lines, sectionName) {
  const startLine = `config ${sectionName}`;
  const start = lines.findIndex((line) => line.trim() === startLine);
  if (start < 0) return [];

  let depth = 0;
  const block = [];
  for (let i = start; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (trimmed.startsWith("config ")) depth += 1;
    if (i > start) block.push(lines[i]);
    if (trimmed === "end") {
      depth -= 1;
      if (depth === 0) {
        block.pop();
        break;
      }
    }
  }
  return block;
}

function findSectionText(lines, sectionName) {
  const startLine = `config ${sectionName}`;
  const start = lines.findIndex((line) => line.trim() === startLine);
  if (start < 0) return "";

  let depth = 0;
  const block = [];
  for (let i = start; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    block.push(lines[i]);
    if (trimmed.startsWith("config ")) depth += 1;
    if (trimmed === "end") {
      depth -= 1;
      if (depth === 0) break;
    }
  }
  return block.join("\n");
}

function parseSetBlock(lines) {
  let depth = 0;
  return lines.reduce((acc, line) => {
    const trimmed = line.trim();
    if (trimmed.startsWith("config ")) {
      depth += 1;
      return acc;
    }
    if (trimmed === "end") {
      depth = Math.max(0, depth - 1);
      return acc;
    }
    if (depth > 0) return acc;
    const set = readSet(line);
    if (set) acc[set.key] = set.value;
    return acc;
  }, {});
}

function collectHeader(lines) {
  return lines
    .filter((line) => line.trim().startsWith("#"))
    .map((line) => line.trim().slice(1))
    .reduce((acc, line) => {
      const [key, ...rest] = line.split("=");
      if (key && rest.length) acc[key] = rest.join("=");
      return acc;
    }, {});
}

function collectRawOtherConfig(lines) {
  const blocks = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed.startsWith("config ")) continue;
    const sectionName = trimmed.slice(7);
    let depth = 0;
    const block = [];
    for (; i < lines.length; i++) {
      const inner = lines[i].trim();
      block.push(lines[i]);
      if (inner.startsWith("config ")) depth += 1;
      if (inner === "end") {
        depth -= 1;
        if (depth === 0) break;
      }
    }
    if (!visualizedSections.has(sectionName)) blocks.push(block.join("\n"));
  }
  return blocks.join("\n\n");
}

function collectVdomBlocks(lines) {
  const start = lines.findIndex((line) => line.trim() === "config vdom");
  if (start < 0) return [];

  const blocks = [];
  let depth = 1;
  let current = null;

  for (let i = start + 1; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (depth === 1) {
      const edit = trimmed.match(/^edit\s+(.+)$/);
      if (edit) {
        current = { name: tokenize(edit[1])[0], lines: [] };
        blocks.push(current);
        continue;
      }
      if (trimmed === "next") {
        current = null;
        continue;
      }
    }
    if (trimmed.startsWith("config ")) depth += 1;
    if (trimmed === "end") {
      depth -= 1;
      if (depth === 0) break;
    }
    if (current && depth >= 1) current.lines.push(lines[i]);
  }

  return blocks;
}

function filterEntriesByVdom(entries, vdomName) {
  return entries.filter((entry) => first(entry, "vdom", "root") === vdomName);
}

function parseEditSection(lines) {
  const entries = [];
  let current = null;
  let depth = 0;

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith("config ")) {
      depth += 1;
      continue;
    }
    if (trimmed === "end") {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth > 0) continue;

    const edit = trimmed.match(/^edit\s+(.+)$/);
    if (edit) {
      current = { id: tokenize(edit[1])[0], raw: [] };
      entries.push(current);
      continue;
    }
    if (trimmed === "next") {
      current = null;
      continue;
    }
    if (current) {
      current.raw.push(line);
      const set = readSet(line);
      if (set) current[set.key] = set.value;
    }
  }

  return entries;
}

function parseVirtualSwitches(lines) {
  const switches = [];
  const stack = [];
  let current = null;
  let inPorts = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === "config port") {
      inPorts = true;
      stack.push("port");
      continue;
    }
    if (trimmed.startsWith("config ")) {
      stack.push(trimmed.slice(7));
      continue;
    }
    if (trimmed === "end") {
      const ended = stack.pop();
      if (ended === "port") inPorts = false;
      continue;
    }
    const edit = trimmed.match(/^edit\s+(.+)$/);
    if (edit && !inPorts) {
      current = { id: tokenize(edit[1])[0], ports: [] };
      switches.push(current);
      continue;
    }
    if (edit && inPorts && current) {
      current.ports.push(tokenize(edit[1])[0]);
      continue;
    }
    if (trimmed === "next" && !inPorts) {
      current = null;
      continue;
    }
    const set = current ? readSet(line) : null;
    if (set && !inPorts) current[set.key] = set.value;
  }
  return switches;
}

function first(entry, key, fallback = "") {
  return entry[key]?.[0] ?? fallback;
}

function join(entry, key, fallback = "") {
  return entry[key]?.join(", ") || fallback;
}

function subnet(entry) {
  const ip = entry.ip;
  if (!ip || ip.length < 2) return "";
  return `${ip[0]} / ${ip[1]}`;
}

function originalEditConfig(item) {
  return [`edit "${item.id}"`, ...item.raw, "next"].join("\n");
}

function objectRawType(type) {
  return {
    address: "config firewall address",
    address6: "config firewall address6",
    addressGroup: "config firewall addrgrp",
    service: "config firewall service custom",
    serviceGroup: "config firewall service group",
  }[type] || "config";
}

function parseObjects(sections) {
  const addressObjects = parseEditSection(sections.firewallAddress).map((item) => ({
    name: item.id,
    kind: "Address",
    type: "address",
    value: join(item, "subnet") || join(item, "start-ip") || join(item, "fqdn") || join(item, "wildcard") || join(item, "associated-interface"),
    members: [],
    interface: join(item, "associated-interface"),
    comment: join(item, "comment") || join(item, "comments"),
    originalConfig: `${objectRawType("address")}\n${originalEditConfig(item)}\nend`,
  }));
  const addressGroups = parseEditSection(sections.firewallAddrgrp).map((item) => ({
    name: item.id,
    kind: "Address Group",
    type: "addressGroup",
    value: join(item, "exclude") === "enable" ? "exclude" : "",
    members: item.member || [],
    interface: "",
    comment: join(item, "comment") || join(item, "comments"),
    originalConfig: `${objectRawType("addressGroup")}\n${originalEditConfig(item)}\nend`,
  }));
  const address6Objects = parseEditSection(sections.firewallAddress6).map((item) => ({
    name: item.id,
    kind: "IPv6 Address",
    type: "address6",
    value: join(item, "ip6") || join(item, "start-ip") || join(item, "end-ip") || join(item, "fqdn"),
    members: [],
    interface: join(item, "associated-interface"),
    comment: join(item, "comment") || join(item, "comments"),
    originalConfig: `${objectRawType("address6")}\n${originalEditConfig(item)}\nend`,
  }));
  const services = parseEditSection(sections.serviceCustom).map((item) => ({
    name: item.id,
    kind: "Service",
    type: "service",
    value: join(item, "tcp-portrange") || join(item, "udp-portrange") || join(item, "protocol") || join(item, "category"),
    members: [],
    interface: "",
    comment: join(item, "comment") || join(item, "comments"),
    originalConfig: `${objectRawType("service")}\n${originalEditConfig(item)}\nend`,
  }));
  const serviceGroups = parseEditSection(sections.serviceGroup).map((item) => ({
    name: item.id,
    kind: "Service Group",
    type: "serviceGroup",
    value: "",
    members: item.member || [],
    interface: "",
    comment: join(item, "comment") || join(item, "comments"),
    originalConfig: `${objectRawType("serviceGroup")}\n${originalEditConfig(item)}\nend`,
  }));

  return addressObjects.concat(address6Objects, addressGroups, services, serviceGroups);
}

function buildObjectUsage(objects, policies, tunnels) {
  const byName = Object.fromEntries(objects.map((object) => [object.name, object]));
  const usage = Object.fromEntries(objects.map((object) => [object.name, []]));
  const record = (name, label) => {
    if (usage[name]) usage[name].push(label);
  };

  policies.forEach((policy) => {
    policy.srcaddr.forEach((name) => record(name, `Policy ${policy.id} source`));
    policy.dstaddr.forEach((name) => record(name, `Policy ${policy.id} destination`));
    policy.service.forEach((name) => record(name, `Policy ${policy.id} service`));
  });
  objects.forEach((object) => {
    object.members.forEach((name) => record(name, `${object.kind} ${object.name} member`));
  });
  tunnels.forEach((tunnel) => {
    record(tunnel.name, `IPsec tunnel ${tunnel.name}`);
    tunnel.phase2.forEach((p2) => {
      [p2.srcName, p2.dstName].forEach((name) => record(name, `IPsec phase2 ${p2.name}`));
    });
  });

  objects.forEach((object) => {
    object.usedBy = usage[object.name] || [];
    object.hasDefinition = Boolean(byName[object.name]);
  });
  return byName;
}

function parseSslVpn(sections) {
  const settings = parseSetBlock(sections.sslSettings);
  const authRules = parseEditSection(findSection(sections.sslSettings, "authentication-rule")).map((item) => ({
    id: item.id,
    groups: item.groups || [],
    portal: first(item, "portal"),
    sourceInterface: item["source-interface"] || [],
    sourceAddress: item["source-address"] || [],
    originalConfig: `config vpn ssl settings\n    config authentication-rule\n${originalEditConfig(item)}\n    end\nend`,
  }));
  const portals = parseEditSection(sections.sslPortal).map((item) => ({
    name: item.id,
    tunnelMode: first(item, "tunnel-mode", "disable"),
    webMode: first(item, "web-mode", "enable"),
    splitTunneling: first(item, "split-tunneling", "enable"),
    ipPools: item["ip-pools"] || [],
    ipv6Pools: item["ipv6-pools"] || [],
    limitLogins: first(item, "limit-user-logins"),
    originalConfig: `config vpn ssl web portal\n${originalEditConfig(item)}\nend`,
  }));
  const userGroups = parseEditSection(sections.userGroup).map((item) => ({
    name: item.id,
    members: item.member || [],
    originalConfig: `config user group\n${originalEditConfig(item)}\nend`,
  }));
  const userGroupByName = Object.fromEntries(userGroups.map((group) => [group.name, group]));

  return {
    settings: {
      port: first(settings, "port"),
      servercert: first(settings, "servercert"),
      minProto: first(settings, "ssl-min-proto-ver"),
      bannedCipher: join(settings, "banned-cipher"),
      sourceInterface: settings["source-interface"] || [],
      sourceAddress: settings["source-address"] || [],
      sourceAddress6: settings["source-address6"] || [],
      tunnelPools: settings["tunnel-ip-pools"] || [],
      tunnelIpv6Pools: settings["tunnel-ipv6-pools"] || [],
      defaultPortal: first(settings, "default-portal"),
      rawConfig: sections.sslSettings.length ? `config vpn ssl settings\n${sections.sslSettings.join("\n")}\nend` : "",
    },
    portals,
    authRules,
    userGroups,
    userGroupByName,
  };
}

function parseCertificates(sections) {
  const ca = parseEditSection(sections.certCa).map((item) => ({
    name: item.id,
    kind: "CA",
    range: first(item, "range"),
    source: first(item, "source"),
    hasCertificate: item.raw.some((line) => line.includes("BEGIN CERTIFICATE")),
    hasPrivateKey: item.raw.some((line) => line.includes("BEGIN") && line.includes("PRIVATE KEY")),
    comments: join(item, "comments") || join(item, "comment"),
    originalConfig: `config vpn certificate ca\n${originalEditConfig(item)}\nend`,
  }));
  const local = parseEditSection(sections.certLocal).map((item) => ({
    name: item.id,
    kind: "Local",
    range: first(item, "range"),
    source: first(item, "source"),
    hasCertificate: item.raw.some((line) => line.includes("BEGIN CERTIFICATE")),
    hasPrivateKey: item.raw.some((line) => line.includes("BEGIN") && line.includes("PRIVATE KEY")),
    comments: join(item, "comments") || join(item, "comment"),
    originalConfig: `config vpn certificate local\n${originalEditConfig(item)}\nend`,
  }));
  return ca.concat(local);
}

function parseVip(sections) {
  const vips = parseEditSection(sections.firewallVip).map((item) => ({
    name: item.id,
    kind: "VIP",
    type: "vip",
    extip: join(item, "extip"),
    mappedip: join(item, "mappedip"),
    extintf: first(item, "extintf"),
    portforward: first(item, "portforward", "disable"),
    protocol: first(item, "protocol"),
    extport: join(item, "extport"),
    mappedport: join(item, "mappedport"),
    comment: join(item, "comment") || join(item, "comments"),
    members: [],
    originalConfig: `config firewall vip\n${originalEditConfig(item)}\nend`,
    usedBy: [],
  }));
  const groups = parseEditSection(sections.firewallVipgrp).map((item) => ({
    name: item.id,
    kind: "VIP Group",
    type: "vipGroup",
    extip: "",
    mappedip: "",
    extintf: first(item, "interface"),
    portforward: "",
    protocol: "",
    extport: "",
    mappedport: "",
    comment: join(item, "comment") || join(item, "comments"),
    members: item.member || [],
    originalConfig: `config firewall vipgrp\n${originalEditConfig(item)}\nend`,
    usedBy: [],
  }));
  return vips.concat(groups);
}

function buildVipUsage(vips, policies) {
  const byName = Object.fromEntries(vips.map((vip) => [vip.name, vip]));
  const record = (name, label) => {
    if (byName[name]) byName[name].usedBy.push(label);
  };
  policies.forEach((policy) => {
    policy.dstaddr.forEach((name) => record(name, `Policy ${policy.id} destination`));
    policy.srcaddr.forEach((name) => record(name, `Policy ${policy.id} source`));
  });
  vips.forEach((vip) => {
    vip.members.forEach((member) => record(member, `${vip.kind} ${vip.name} member`));
  });
  return byName;
}

function parseRoutes(sections) {
  return parseEditSection(sections.routerStatic).map((item) => ({
    id: item.id,
    dst: join(item, "dst", "0.0.0.0 0.0.0.0"),
    gateway: first(item, "gateway"),
    device: first(item, "device"),
    distance: first(item, "distance", "10"),
    priority: first(item, "priority"),
    status: first(item, "status", "enable"),
    comment: join(item, "comment") || join(item, "comments"),
    originalConfig: `config router static\n${originalEditConfig(item)}\nend`,
  }));
}

function parseSdwan(sections) {
  const settings = parseSetBlock(sections.sdwan);
  const nested = (name) => parseEditSection(findSection(sections.sdwan, name));
  const zones = nested("zone").map((item) => ({
    id: item.id,
    name: item.id,
    originalConfig: `config system sdwan\n    config zone\n${originalEditConfig(item)}\n    end\nend`,
  }));
  const members = nested("members").map((item) => ({
    id: item.id,
    interface: first(item, "interface"),
    zone: first(item, "zone"),
    gateway: first(item, "gateway"),
    source: first(item, "source"),
    cost: first(item, "cost"),
    status: first(item, "status", "enable"),
    originalConfig: `config system sdwan\n    config members\n${originalEditConfig(item)}\n    end\nend`,
  }));
  const memberById = Object.fromEntries(members.map((member) => [member.id, member]));
  const healthChecks = nested("health-check").map((item) => ({
    name: item.id,
    server: item.server || [],
    protocol: first(item, "protocol"),
    interval: first(item, "interval"),
    members: item.members || [],
    slaFailLogPeriod: first(item, "sla-fail-log-period"),
    slaPassLogPeriod: first(item, "sla-pass-log-period"),
    originalConfig: `config system sdwan\n    config health-check\n${originalEditConfig(item)}\n    end\nend`,
  }));
  const services = nested("service").map((item) => ({
    id: item.id,
    name: first(item, "name", item.id),
    mode: first(item, "mode"),
    status: first(item, "status", "enable"),
    src: item.src || [],
    dst: item.dst || [],
    healthCheck: first(item, "health-check"),
    linkCostFactor: join(item, "link-cost-factor"),
    priorityMembers: item["priority-members"] || [],
    originalConfig: `config system sdwan\n    config service\n${originalEditConfig(item)}\n    end\nend`,
  }));
  return {
    status: first(settings, "status", "disable"),
    zones,
    members,
    memberById,
    healthChecks,
    services,
    rawConfig: sections.sdwan.length ? `config system sdwan\n${sections.sdwan.join("\n")}\nend` : "",
  };
}

function buildVdomModel({ fileName, generatedAt, header, system, ha, lines, vdomName, globalInterfaceEntries = [], preferGlobalInterfaceFilter = false }) {
  const sections = Object.fromEntries(
    Object.entries(sectionMap).map(([key, name]) => [key, findSection(lines, name)])
  );
  const localInterfaces = parseEditSection(sections.interfaces);
  const interfaces = preferGlobalInterfaceFilter
    ? filterEntriesByVdom(globalInterfaceEntries, vdomName)
    : (localInterfaces.length ? localInterfaces : filterEntriesByVdom(globalInterfaceEntries, vdomName));
  const virtualSwitches = parseVirtualSwitches(sections.virtualSwitches);
  const policies = parseEditSection(sections.policies);
  const phase1 = parseEditSection(sections.phase1);
  const phase2 = parseEditSection(sections.phase2);
  const switchByName = Object.fromEntries(virtualSwitches.map((sw) => [sw.id, sw]));
  const phase2ByPhase1 = phase2.reduce((acc, item) => {
    const p1 = first(item, "phase1name", item.id);
    acc[p1] = acc[p1] || [];
    acc[p1].push(item);
    return acc;
  }, {});

  const ports = interfaces.map((item) => ({
    name: item.id,
    alias: join(item, "alias"),
    type: first(item, "type", "unknown"),
    role: first(item, "role"),
    ip: subnet(item),
    allowaccess: join(item, "allowaccess"),
    status: first(item, "status", "up"),
    parentInterface: first(item, "interface"),
    members: switchByName[item.id]?.ports || [],
    snmpIndex: first(item, "snmp-index"),
    originalConfig: `config system interface\n${originalEditConfig(item)}\nend`,
  }));

  const policyRows = policies.map((item, index) => ({
    order: index + 1,
    id: item.id,
    name: join(item, "name"),
    action: first(item, "action", "deny"),
    srcintf: item.srcintf || [],
    dstintf: item.dstintf || [],
    srcaddr: item.srcaddr || [],
    dstaddr: item.dstaddr || [],
    service: item.service || [],
    schedule: join(item, "schedule", "always"),
    nat: first(item, "nat", "disable"),
    ips: join(item, "ips-sensor"),
    av: join(item, "av-profile"),
    ssl: join(item, "ssl-ssh-profile"),
    logtraffic: first(item, "logtraffic"),
    comments: join(item, "comments"),
    originalConfig: [`edit ${item.id}`, ...item.raw, "next"].join("\n"),
  }));

  const tunnels = phase1.map((item) => ({
    name: item.id,
    interface: first(item, "interface"),
    remoteGw: first(item, "remote-gw"),
    mode: first(item, "mode"),
    proposal: join(item, "proposal"),
    dhgrp: join(item, "dhgrp"),
    localid: join(item, "localid"),
    peerid: join(item, "peerid"),
    monitor: join(item, "monitor"),
    phase2: (phase2ByPhase1[item.id] || []).map((p2) => ({
      name: p2.id,
      proposal: join(p2, "proposal"),
      srcSubnet: join(p2, "src-subnet"),
      dstSubnet: join(p2, "dst-subnet", "0.0.0.0/0"),
      srcAddrType: join(p2, "src-addr-type"),
      dstAddrType: join(p2, "dst-addr-type"),
      srcName: join(p2, "src-name"),
      dstName: join(p2, "dst-name"),
      autoNegotiate: first(p2, "auto-negotiate", "disable"),
    })),
  }));
  const objects = parseObjects(sections);
  const objectByName = buildObjectUsage(objects, policyRows, tunnels);
  const sslvpn = parseSslVpn(sections);
  const certificates = parseCertificates(sections);
  const vips = parseVip(sections);
  const vipByName = buildVipUsage(vips, policyRows);
  const routes = parseRoutes(sections);
  const sdwan = parseSdwan(sections);

  return {
    fileName,
    vdomName,
    generatedAt,
    header,
    system,
    ha,
    rawOtherConfig: collectRawOtherConfig(lines),
    objects,
    objectByName,
    sslvpn,
    certificates,
    vips,
    vipByName,
    routes,
    sdwan,
    ports,
    policies: policyRows,
    tunnels,
    stats: {
      interfaces: ports.length,
      physicalPorts: ports.filter((p) => p.type === "physical").length,
      policies: policyRows.length,
      accepts: policyRows.filter((p) => p.action === "accept").length,
      denies: policyRows.filter((p) => p.action !== "accept").length,
      tunnels: tunnels.length,
      phase2: phase2.length,
      objects: objects.length,
      sslPortals: sslvpn.portals.length,
      certificates: certificates.length,
      vips: vips.length,
      routes: routes.length,
      sdwanMembers: sdwan.members.length,
      sdwanRules: sdwan.services.length,
    },
  };
}

function parseConfig(text, fileName) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const generatedAt = new Date().toLocaleString();
  const header = collectHeader(lines);
  const globalLines = findSection(lines, sectionMap.global);
  const haLines = findSection(lines, sectionMap.ha);
  const globalSettings = parseSetBlock(globalLines);
  const haSettings = parseSetBlock(haLines);
  const system = {
    hostname: first(globalSettings, "hostname"),
    alias: first(globalSettings, "alias"),
    timezone: first(globalSettings, "timezone"),
    firmware: header["config-version"] || "",
    build: header.buildno || "",
    adminPort: first(globalSettings, "admin-sport"),
    adminTimeout: first(globalSettings, "admintimeout"),
    language: first(globalSettings, "language"),
    vdom: header.global_vdom || "",
    rawConfig: findSectionText(lines, sectionMap.global),
  };
  const ha = {
    mode: first(haSettings, "mode", "standalone"),
    groupName: first(haSettings, "group-name"),
    groupId: first(haSettings, "group-id"),
    priority: first(haSettings, "priority"),
    override: first(haSettings, "override"),
    hbdev: join(haSettings, "hbdev"),
    sessionPickup: first(haSettings, "session-pickup"),
    rawConfig: findSectionText(lines, sectionMap.ha),
  };
  const globalInterfaceEntries = parseEditSection(findSection(lines, sectionMap.interfaces));
  const vdomBlocks = collectVdomBlocks(lines);
  const vdoms = {};

  if (vdomBlocks.length) {
    vdomBlocks.forEach((block) => {
      vdoms[block.name] = buildVdomModel({ fileName, generatedAt, header, system, ha, lines: block.lines, vdomName: block.name, globalInterfaceEntries });
    });
  } else {
    const names = Array.from(new Set(globalInterfaceEntries.map((entry) => first(entry, "vdom", "root"))));
    const rootNames = names.length ? names : ["root"];
    rootNames.forEach((name) => {
      vdoms[name] = buildVdomModel({ fileName, generatedAt, header, system, ha, lines, vdomName: name, globalInterfaceEntries, preferGlobalInterfaceFilter: true });
    });
  }

  return {
    fileName,
    generatedAt,
    system,
    ha,
    vdoms,
    vdomNames: Object.keys(vdoms),
  };
}

function currentModel() {
  if (!state.report) return null;
  return state.report.vdoms[state.activeVdom] || state.report.vdoms[state.report.vdomNames[0]];
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function objectPills(values, objectByName = {}) {
  return (Array.isArray(values) ? values : String(values || "").split(", "))
    .filter(Boolean)
    .map((value) => {
      const object = objectByName[value];
      if (!object) return `<span class="pill">${escapeHtml(value)}</span>`;
      return `<button class="pill object-link" type="button" data-object-name="${escapeHtml(value)}" title="View ${escapeHtml(object.kind)} object">${escapeHtml(value)}</button>`;
    })
    .join("");
}

function pills(values) {
  return objectPills(values);
}

function vipPills(values, model) {
  return (Array.isArray(values) ? values : String(values || "").split(", "))
    .filter(Boolean)
    .map((value) => {
      const vip = model.vipByName[value];
      if (vip) return `<button class="pill vip-link" type="button" data-vip-name="${escapeHtml(value)}" title="View ${escapeHtml(vip.kind)}">${escapeHtml(value)}</button>`;
      const object = model.objectByName[value];
      if (object) return `<button class="pill object-link" type="button" data-object-name="${escapeHtml(value)}" title="View ${escapeHtml(object.kind)} object">${escapeHtml(value)}</button>`;
      return `<span class="pill">${escapeHtml(value)}</span>`;
    })
    .join("");
}

function table(headers, rows, mapper) {
  return `<div class="table-wrap"><table>
    <thead><tr>${headers.map((h) => `<th>${escapeHtml(h)}</th>`).join("")}</tr></thead>
    <tbody>${rows.map((row) => `<tr>${mapper(row).map((cell) => `<td>${cell}</td>`).join("")}</tr>`).join("")}</tbody>
  </table></div>`;
}

function groupedPolicyTable(model) {
  const policies = model.policies;
  const objectByName = model.objectByName;
  const headers = ["Order", "ID", "Name", "Action", "Destination Interface", "Source", "Destination", "Service", "NAT", "Security", "Config"];
  const groups = new Map();
  policies.forEach((policy) => {
    const key = policy.srcintf.length ? policy.srcintf.join(", ") : "(none)";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(policy);
  });

  const rows = Array.from(groups.entries()).map(([srcintf, items]) => {
    const groupRow = `<tr class="group-row"><td colspan="${headers.length}">
      <button class="group-toggle" type="button" aria-expanded="true">-</button>
      <strong>${escapeHtml(srcintf)}</strong>
      <span>${items.length} polic${items.length === 1 ? "y" : "ies"}</span>
    </td></tr>`;
    const itemRows = items.map((p) => `<tr class="policy-row" data-group="${escapeHtml(srcintf)}">
      <td>${escapeHtml(p.order)}</td>
      <td>${escapeHtml(p.id)}</td>
      <td>${escapeHtml(p.name)}</td>
      <td><span class="${p.action === "accept" ? "accept" : "deny"}">${escapeHtml(p.action)}</span></td>
      <td>${pills(p.dstintf)}</td>
      <td>${vipPills(p.srcaddr, model)}</td>
      <td>${vipPills(p.dstaddr, model)}</td>
      <td>${objectPills(p.service, objectByName)}</td>
      <td>${escapeHtml(p.nat)}</td>
      <td>${escapeHtml([p.ips && `IPS: ${p.ips}`, p.av && `AV: ${p.av}`, p.ssl && `SSL: ${p.ssl}`].filter(Boolean).join(" | "))}</td>
      <td><button class="config-view-btn" type="button" data-policy-id="${escapeHtml(p.id)}">View</button></td>
    </tr>`).join("");
    return groupRow + itemRows;
  }).join("");

  return `<div class="table-wrap grouped-table"><table>
    <thead><tr>${headers.map((h) => `<th>${escapeHtml(h)}</th>`).join("")}</tr></thead>
    <tbody>${rows}</tbody>
  </table></div>`;
}

function renderRoutes(model) {
  return sectionWithFilter("Static Routes", table(
    ["ID", "Destination", "Gateway", "Device", "Distance", "Priority", "Status", "Comment", "Config"],
    model.routes,
    (route) => [
      escapeHtml(route.id),
      escapeHtml(route.dst),
      escapeHtml(route.gateway),
      escapeHtml(route.device),
      escapeHtml(route.distance),
      escapeHtml(route.priority),
      escapeHtml(route.status),
      escapeHtml(route.comment),
      `<button class="route-view-btn" type="button" data-route-id="${escapeHtml(route.id)}">View</button>`,
    ]
  ));
}

function renderVip(model) {
  return sectionWithFilter("VIP", table(
    ["Name", "Kind", "External", "Mapped", "Interface", "Port Forward", "Ports", "Members", "Used By", "Config"],
    model.vips,
    (vip) => [
      `<button class="object-name-link vip-link" type="button" data-vip-name="${escapeHtml(vip.name)}">${escapeHtml(vip.name)}</button>`,
      escapeHtml(vip.kind),
      escapeHtml(vip.extip),
      escapeHtml(vip.mappedip),
      escapeHtml(vip.extintf),
      escapeHtml(vip.portforward),
      escapeHtml([vip.protocol, vip.extport && `ext ${vip.extport}`, vip.mappedport && `map ${vip.mappedport}`].filter(Boolean).join(" / ")),
      vipPills(vip.members, model),
      vip.usedBy.length ? vip.usedBy.map((item) => `<span class="pill usage-pill">${escapeHtml(item)}</span>`).join("") : '<span class="muted">not referenced</span>',
      `<button class="vip-view-btn" type="button" data-vip-name="${escapeHtml(vip.name)}">View</button>`,
    ]
  ));
}

function sdwanMemberPills(memberIds, model) {
  return (memberIds || []).map((id) => {
    const member = model.sdwan.memberById[id];
    if (!member) return `<span class="pill">${escapeHtml(id)}</span>`;
    return `<button class="pill sdwan-member-link" type="button" data-sdwan-member-id="${escapeHtml(id)}">${escapeHtml(id)}: ${escapeHtml(member.interface)}</button>`;
  }).join("");
}

function renderSdwan(model) {
  return `
    <div class="system-grid">
      <section>
        <div class="section-head"><h2>SD-WAN Summary</h2></div>
        ${keyValueTable([
          ["Status", model.sdwan.status],
          ["Zones", String(model.sdwan.zones.length)],
          ["Members", String(model.sdwan.members.length)],
          ["Health Checks", String(model.sdwan.healthChecks.length)],
          ["Rules", String(model.sdwan.services.length)],
        ])}
      </section>
      <section>${rawConfigPanel("Original SD-WAN Block", model.sdwan.rawConfig)}</section>
    </div>
    ${sectionWithFilter("SD-WAN Zones", table(
      ["Zone", "Config"],
      model.sdwan.zones,
      (zone) => [
        escapeHtml(zone.name),
        `<button class="sdwan-zone-view-btn" type="button" data-sdwan-zone="${escapeHtml(zone.name)}">View</button>`,
      ]
    ))}
    ${sectionWithFilter("SD-WAN Members", table(
      ["ID", "Interface", "Zone", "Gateway", "Source", "Cost", "Status", "Config"],
      model.sdwan.members,
      (member) => [
        escapeHtml(member.id),
        escapeHtml(member.interface),
        escapeHtml(member.zone),
        escapeHtml(member.gateway),
        escapeHtml(member.source),
        escapeHtml(member.cost),
        escapeHtml(member.status),
        `<button class="sdwan-member-view-btn" type="button" data-sdwan-member-id="${escapeHtml(member.id)}">View</button>`,
      ]
    ))}
    ${sectionWithFilter("SD-WAN Health Checks", table(
      ["Name", "Server", "Protocol", "Interval", "Members", "Config"],
      model.sdwan.healthChecks,
      (check) => [
        escapeHtml(check.name),
        pills(check.server),
        escapeHtml(check.protocol),
        escapeHtml(check.interval),
        sdwanMemberPills(check.members, model),
        `<button class="sdwan-health-view-btn" type="button" data-sdwan-health="${escapeHtml(check.name)}">View</button>`,
      ]
    ))}
    ${sectionWithFilter("SD-WAN Rules", table(
      ["ID", "Name", "Mode", "Status", "Source", "Destination", "Health Check", "Priority Members", "Cost Factor", "Config"],
      model.sdwan.services,
      (rule) => [
        escapeHtml(rule.id),
        escapeHtml(rule.name),
        escapeHtml(rule.mode),
        escapeHtml(rule.status),
        vipPills(rule.src, model),
        vipPills(rule.dst, model),
        escapeHtml(rule.healthCheck),
        sdwanMemberPills(rule.priorityMembers, model),
        escapeHtml(rule.linkCostFactor),
        `<button class="sdwan-rule-view-btn" type="button" data-sdwan-rule-id="${escapeHtml(rule.id)}">View</button>`,
      ]
    ))}`;
}

function renderObjects(model) {
  const tabs = [
    ["address", "Address", (object) => object.type === "address" || object.type === "address6"],
    ["address-group", "Address Group", (object) => object.type === "addressGroup"],
    ["service", "Service", (object) => object.type === "service"],
    ["service-group", "Service Group", (object) => object.type === "serviceGroup"],
  ];
  const panels = tabs.map(([key, label, predicate], index) => {
    const rows = model.objects
      .filter(predicate)
      .sort((a, b) => a.name.localeCompare(b.name));
    return `<section class="object-panel ${index === 0 ? "active" : ""}" data-object-panel="${key}">
      ${table(
        ["Name", "Kind", "Value", "Members", "Interface", "Used By", "Config"],
        rows,
        (object) => [
          `<button class="object-name-link" type="button" data-object-name="${escapeHtml(object.name)}">${escapeHtml(object.name)}</button>`,
          escapeHtml(object.kind),
          escapeHtml(object.value),
          objectPills(object.members, model.objectByName),
          escapeHtml(object.interface),
          object.usedBy.length ? object.usedBy.map((item) => `<span class="pill usage-pill">${escapeHtml(item)}</span>`).join("") : '<span class="muted">not referenced</span>',
          `<button class="object-view-btn" type="button" data-object-name="${escapeHtml(object.name)}">View</button>`,
        ]
      )}
    </section>`;
  }).join("");

  return `<div class="section-head">
    <h2>Objects</h2>
    <input class="filter" placeholder="Filter objects">
  </div>
  <div class="object-tabs" aria-label="Object type filters">
    ${tabs.map(([key, label, predicate], index) => {
      const count = model.objects.filter(predicate).length;
      return `<button class="object-tab ${index === 0 ? "active" : ""}" type="button" data-object-tab="${key}">${escapeHtml(label)} <span>${count}</span></button>`;
    }).join("")}
  </div>
  ${panels}`;
}

function sslGroupPills(groups, model) {
  return (groups || []).map((name) => {
    const group = model.sslvpn.userGroupByName[name];
    if (!group) return `<span class="pill">${escapeHtml(name)}</span>`;
    return `<button class="pill ssl-group-link" type="button" data-group-name="${escapeHtml(name)}">${escapeHtml(name)}</button>`;
  }).join("");
}

function certPill(name, model) {
  if (!name) return "";
  const cert = model.certificates.find((item) => item.name === name);
  if (!cert) return `<span class="pill">${escapeHtml(name)}</span>`;
  return `<button class="pill cert-link" type="button" data-cert-name="${escapeHtml(name)}">${escapeHtml(name)}</button>`;
}

function renderSslVpn(model) {
  const settings = model.sslvpn.settings;
  return `
    <div class="system-grid">
      <section>
        <div class="section-head"><h2>SSL VPN Settings</h2></div>
        ${keyValueTable([
          ["Port", settings.port],
          ["Server Certificate", certPill(settings.servercert, model), true],
          ["Minimum TLS", settings.minProto],
          ["Banned Cipher", settings.bannedCipher],
          ["Source Interface", settings.sourceInterface.join(", ")],
          ["Source Address", settings.sourceAddress.join(", ")],
          ["IPv6 Source Address", settings.sourceAddress6.join(", ")],
          ["Tunnel Pools", settings.tunnelPools.join(", ")],
          ["IPv6 Tunnel Pools", settings.tunnelIpv6Pools.join(", ")],
          ["Default Portal", settings.defaultPortal],
        ])}
      </section>
      <section>${rawConfigPanel("Original SSL VPN Settings", settings.rawConfig)}</section>
    </div>
    ${sectionWithFilter("SSL VPN Portals", table(
      ["Portal", "Tunnel", "Web", "Split Tunnel", "IP Pools", "IPv6 Pools", "Limit Logins", "Config"],
      model.sslvpn.portals,
      (portal) => [
        escapeHtml(portal.name),
        escapeHtml(portal.tunnelMode),
        escapeHtml(portal.webMode),
        escapeHtml(portal.splitTunneling),
        objectPills(portal.ipPools, model.objectByName),
        objectPills(portal.ipv6Pools, model.objectByName),
        escapeHtml(portal.limitLogins),
        `<button class="ssl-portal-view-btn" type="button" data-portal-name="${escapeHtml(portal.name)}">View</button>`,
      ]
    ))}
    ${sectionWithFilter("SSL VPN Authentication Rules", table(
      ["Rule", "Groups", "Portal", "Source Interface", "Source Address", "Config"],
      model.sslvpn.authRules,
      (rule) => [
        escapeHtml(rule.id),
        sslGroupPills(rule.groups, model),
        escapeHtml(rule.portal),
        pills(rule.sourceInterface),
        objectPills(rule.sourceAddress, model.objectByName),
        `<button class="ssl-rule-view-btn" type="button" data-rule-id="${escapeHtml(rule.id)}">View</button>`,
      ]
    ))}
    ${sectionWithFilter("User Groups", table(
      ["Group", "Members", "Config"],
      model.sslvpn.userGroups,
      (group) => [
        `<button class="object-name-link ssl-group-link" type="button" data-group-name="${escapeHtml(group.name)}">${escapeHtml(group.name)}</button>`,
        pills(group.members),
        `<button class="ssl-group-view-btn" type="button" data-group-name="${escapeHtml(group.name)}">View</button>`,
      ]
    ))}`;
}

function renderCertificates(model) {
  return sectionWithFilter("Certificates", table(
    ["Name", "Kind", "Range", "Source", "Certificate", "Private Key", "Comments", "Config"],
    model.certificates,
    (cert) => [
      `<button class="object-name-link cert-link" type="button" data-cert-name="${escapeHtml(cert.name)}">${escapeHtml(cert.name)}</button>`,
      escapeHtml(cert.kind),
      escapeHtml(cert.range),
      escapeHtml(cert.source),
      cert.hasCertificate ? '<span class="accept">present</span>' : '<span class="muted">not shown</span>',
      cert.hasPrivateKey ? '<span class="warning">present</span>' : '<span class="muted">not shown</span>',
      escapeHtml(cert.comments),
      `<button class="cert-view-btn" type="button" data-cert-name="${escapeHtml(cert.name)}">View</button>`,
    ]
  ));
}

function renderTopology(model) {
  const nodes = model.ports
    .filter((p) => p.role === "wan" || (p.type !== "physical" && p.type !== "tunnel"))
    .slice(0, 22);
  const tunnels = model.tunnels.slice(0, 12);
  const left = nodes.filter((p) => p.role === "wan" || p.type === "tunnel");
  const right = nodes.filter((p) => p.role !== "wan" && p.type !== "tunnel");
  const tunnelNodes = tunnels.map((t) => ({ name: t.name, type: "tunnel", role: "tunnel" }));
  const allRight = right.concat(tunnelNodes);
  const height = Math.max(420, Math.max(left.length, allRight.length, 1) * 54 + 70);
  const positions = new Map();
  const svgNodes = [];

  function place(list, x, css) {
    list.forEach((node, index) => {
      const y = 34 + index * 54;
      positions.set(node.name, { x, y });
      svgNodes.push(`<g class="node ${css || node.role || node.type}" transform="translate(${x},${y})">
        <rect width="188" height="34"></rect>
        <text x="10" y="22">${escapeHtml(node.name)}</text>
      </g>`);
    });
  }

  place(left, 24);
  place(allRight, 600);

  const flows = [];
  model.policies.slice(0, 140).forEach((policy) => {
    policy.srcintf.forEach((src) => {
      policy.dstintf.forEach((dst) => {
        const a = positions.get(src);
        const b = positions.get(dst);
        if (!a || !b) return;
        const cls = policy.action === "accept" ? "accept" : "deny";
        flows.push(`<path class="flow ${cls}" d="M ${a.x + 188} ${a.y + 17} C ${a.x + 315} ${a.y + 17}, ${b.x - 130} ${b.y + 17}, ${b.x} ${b.y + 17}">
          <title>${escapeHtml(policy.id)} ${escapeHtml(policy.name || policy.action)}</title>
        </path>`);
      });
    });
  });

  return `<svg class="topology" viewBox="0 0 820 ${height}" role="img" aria-label="Policy topology">
    <defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#667085"></path></marker></defs>
    ${flows.join("")}
    ${svgNodes.join("")}
  </svg>`;
}

function portByName(model) {
  return Object.fromEntries(model.ports.map((port) => [port.name.toLowerCase(), port]));
}

function portClass(port) {
  if (!port) return "empty";
  if (port.status === "down") return "down";
  if (port.role === "wan") return "wan";
  if (port.type === "tunnel") return "tunnel";
  if (port.members?.length) return "switch";
  return "up";
}

function portTitle(port, fallback) {
  if (!port) return fallback;
  return `${port.name}${port.alias ? ` - ${port.alias}` : ""}${port.ip ? ` (${port.ip})` : ""}`;
}

function portJack(port, label, extraClass = "") {
  const cls = portClass(port);
  const data = port ? ` data-port-name="${escapeHtml(port.name)}"` : "";
  return `<button class="port-jack ${cls} ${extraClass}" type="button"${data} title="${escapeHtml(portTitle(port, label))}" aria-label="${escapeHtml(portTitle(port, label))}">
    <span class="pins"></span>
    <span class="led led-left"></span>
    <span class="led led-right"></span>
    <span class="port-label">${escapeHtml(label)}</span>
  </button>`;
}

function renderPortPanel(model) {
  const byName = portByName(model);
  const numbered = Array.from({ length: 12 }, (_, i) => {
    const name = `port${i + 1}`;
    return portJack(byName[name], String(i + 1));
  }).join("");

  return `<div class="front-panel" aria-label="FortiGate front panel port view">
    <div class="console-block">
      <div class="console-title">CONSOLE</div>
      <div class="console-port"><span></span></div>
      <div class="usb-label">USB</div>
    </div>
    <div class="uplinks">
      ${portJack(byName.wan1, "WAN 1", "large")}
      ${portJack(byName.wan2, "WAN 2", "large")}
      ${portJack(byName.dmz, "DMZ", "large")}
    </div>
    <div class="numbered-bank">${numbered}</div>
  </div>`;
}

function keyValueTable(rows) {
  return table(["Item", "Value"], rows, (row) => [
    escapeHtml(row[0]),
    row[1] === "" ? '<span class="muted">not configured</span>' : (row[2] === true ? row[1] : escapeHtml(row[1])),
  ]);
}

function rawConfigPanel(title, rawText) {
  return `<div class="section-head"><h2>${escapeHtml(title)}</h2></div>
    <pre class="raw-config">${escapeHtml(rawText || "No config block found.")}</pre>`;
}

function renderModel(model) {
  $("#report").classList.remove("hidden");
  $("#overview").innerHTML = `
    <div class="metric-grid">
      <div class="metric"><strong>${model.stats.interfaces}</strong><span>interfaces</span></div>
      <div class="metric"><strong>${model.stats.physicalPorts}</strong><span>physical ports</span></div>
      <div class="metric"><strong>${model.stats.policies}</strong><span>firewall policies</span></div>
      <div class="metric"><strong>${model.stats.tunnels}</strong><span>IPsec phase 1 tunnels</span></div>
      <div class="metric"><strong>${model.stats.objects}</strong><span>objects</span></div>
      <div class="metric"><strong>${model.stats.certificates}</strong><span>certificates</span></div>
      <div class="metric"><strong>${model.stats.routes}</strong><span>static routes</span></div>
      <div class="metric"><strong>${model.stats.vips}</strong><span>VIP entries</span></div>
      <div class="metric"><strong>${model.stats.sdwanRules}</strong><span>SD-WAN rules</span></div>
    </div>
    <div class="system-grid">
      <section>
        <div class="section-head"><h2>FortiGate System Info</h2></div>
        ${keyValueTable([
          ["Hostname", model.system.hostname],
          ["Alias", model.system.alias],
          ["Selected VDOM", model.vdomName],
          ["Firmware", model.system.firmware],
          ["Build", model.system.build],
          ["Timezone", model.system.timezone],
          ["Language", model.system.language],
          ["Admin HTTPS Port", model.system.adminPort],
          ["Admin Timeout", model.system.adminTimeout],
          ["Global VDOM", model.system.vdom],
        ])}
      </section>
      <section>
        <div class="section-head"><h2>HA Summary</h2></div>
        ${keyValueTable([
          ["Mode", model.ha.mode],
          ["Group Name", model.ha.groupName],
          ["Group ID", model.ha.groupId],
          ["Priority", model.ha.priority],
          ["Override", model.ha.override],
          ["Heartbeat Interfaces", model.ha.hbdev],
          ["Session Pickup", model.ha.sessionPickup],
        ])}
      </section>
    </div>
    ${renderTopology(model)}
    ${table(["Item", "Value"], [
      ["File", model.fileName],
      ["VDOM", model.vdomName],
      ["Generated", model.generatedAt],
      ["Accept Policies", model.stats.accepts],
      ["Deny/Implicit Policies", model.stats.denies],
      ["Phase 2 Selectors", model.stats.phase2],
    ], (row) => [escapeHtml(row[0]), escapeHtml(row[1])])}`;

  $("#ha").innerHTML = `
    <div class="system-grid">
      <section>
        <div class="section-head"><h2>HA Config</h2></div>
        ${keyValueTable([
          ["Mode", model.ha.mode],
          ["Group Name", model.ha.groupName],
          ["Group ID", model.ha.groupId],
          ["Priority", model.ha.priority],
          ["Override", model.ha.override],
          ["Heartbeat Interfaces", model.ha.hbdev],
          ["Session Pickup", model.ha.sessionPickup],
        ])}
      </section>
      <section>${rawConfigPanel("Original HA Block", model.ha.rawConfig)}</section>
    </div>`;

  $("#ports").innerHTML = renderPortPanel(model) + sectionWithFilter("Ports", table(
    ["Name", "Alias", "Type", "Role", "IP", "Access", "Status", "Parent", "Members", "Config"],
    model.ports,
    (p) => [p.name, p.alias, p.type, p.role, p.ip, p.allowaccess, p.status, p.parentInterface].map(escapeHtml)
      .concat(pills(p.members), `<button class="port-view-btn" type="button" data-port-name="${escapeHtml(p.name)}">View</button>`)
  ));

  $("#policies").innerHTML = sectionWithFilter("Policies", groupedPolicyTable(model));
  $("#objects").innerHTML = renderObjects(model);

  const tunnelRows = model.tunnels.flatMap((t) => {
    if (!t.phase2.length) return [{ ...t, phase2Name: "", srcSubnet: "", dstSubnet: "", phase2Proposal: "" }];
    return t.phase2.map((p2) => ({ ...t, phase2Name: p2.name, srcSubnet: p2.srcSubnet, dstSubnet: p2.dstSubnet, srcName: p2.srcName, dstName: p2.dstName, phase2Proposal: p2.proposal, autoNegotiate: p2.autoNegotiate }));
  });
  $("#ipsec").innerHTML = sectionWithFilter("IPSec Tunnels", table(
    ["Tunnel", "WAN", "Remote Gateway", "Mode", "Phase 1 Proposal", "Local ID", "Peer ID", "Phase 2", "Source", "Destination", "Phase 2 Proposal"],
    tunnelRows,
    (t) => [t.name, t.interface, t.remoteGw, t.mode, t.proposal, t.localid, t.peerid, t.phase2Name].map(escapeHtml)
      .concat(objectPills(t.srcName || t.srcSubnet, model.objectByName), objectPills(t.dstName || t.dstSubnet, model.objectByName), escapeHtml(t.phase2Proposal))
  ));

  $("#routes").innerHTML = renderRoutes(model);
  $("#vip").innerHTML = renderVip(model);
  $("#sdwan").innerHTML = renderSdwan(model);
  $("#sslvpn").innerHTML = renderSslVpn(model);
  $("#certificates").innerHTML = renderCertificates(model);

  $("#raw").innerHTML = rawConfigPanel("Other Raw Config", model.rawOtherConfig);

  $$(".filter").forEach((input) => input.addEventListener("input", filterTable));
  $$(".group-toggle").forEach((button) => button.addEventListener("click", togglePolicyGroup));
  $$(".config-view-btn").forEach((button) => button.addEventListener("click", showPolicyConfig));
  $$(".port-view-btn,.port-jack[data-port-name]").forEach((button) => button.addEventListener("click", showPortConfig));
  $$(".object-link,.object-view-btn,.object-name-link").forEach((button) => button.addEventListener("click", showObjectConfig));
  $$(".object-tab").forEach((button) => button.addEventListener("click", switchObjectTab));
  $$(".ssl-portal-view-btn").forEach((button) => button.addEventListener("click", showSslPortalConfig));
  $$(".ssl-rule-view-btn").forEach((button) => button.addEventListener("click", showSslRuleConfig));
  $$(".ssl-group-link,.ssl-group-view-btn").forEach((button) => button.addEventListener("click", showSslGroupConfig));
  $$(".cert-link,.cert-view-btn").forEach((button) => button.addEventListener("click", showCertificateConfig));
  $$(".route-view-btn").forEach((button) => button.addEventListener("click", showRouteConfig));
  $$(".vip-link,.vip-view-btn").forEach((button) => button.addEventListener("click", showVipConfig));
  $$(".sdwan-zone-view-btn").forEach((button) => button.addEventListener("click", showSdwanZoneConfig));
  $$(".sdwan-member-link,.sdwan-member-view-btn").forEach((button) => button.addEventListener("click", showSdwanMemberConfig));
  $$(".sdwan-health-view-btn").forEach((button) => button.addEventListener("click", showSdwanHealthConfig));
  $$(".sdwan-rule-view-btn").forEach((button) => button.addEventListener("click", showSdwanRuleConfig));
  $$("#htmlBtn,#excelBtn,#pdfBtn").forEach((button) => { button.disabled = false; });
}

function sectionWithFilter(title, content) {
  return `<div class="section-head"><h2>${escapeHtml(title)}</h2><input class="filter" placeholder="Filter ${escapeHtml(title.toLowerCase())}"></div>${content}`;
}

function filterTable(event) {
  const value = event.target.value.toLowerCase();
  const panel = event.target.closest(".tab-panel");
  const groups = panel.querySelectorAll(".group-row");
  if (!groups.length) {
    panel.querySelectorAll("tbody tr").forEach((row) => {
      row.style.display = row.textContent.toLowerCase().includes(value) ? "" : "none";
    });
    return;
  }

  groups.forEach((group) => {
    const itemRows = [];
    let next = group.nextElementSibling;
    while (next && !next.classList.contains("group-row")) {
      itemRows.push(next);
      next = next.nextElementSibling;
    }
    const groupMatches = group.textContent.toLowerCase().includes(value);
    const matchedRows = itemRows.filter((row) => groupMatches || row.textContent.toLowerCase().includes(value));
    group.style.display = matchedRows.length ? "" : "none";
    itemRows.forEach((row) => {
      row.style.display = matchedRows.includes(row) && !group.classList.contains("collapsed") ? "" : "none";
    });
  });
}

function togglePolicyGroup(event) {
  const group = event.currentTarget.closest(".group-row");
  const collapsed = !group.classList.toggle("collapsed");
  event.currentTarget.textContent = collapsed ? "-" : "+";
  event.currentTarget.setAttribute("aria-expanded", String(collapsed));
  let next = group.nextElementSibling;
  while (next && !next.classList.contains("group-row")) {
    next.style.display = collapsed ? "" : "none";
    next = next.nextElementSibling;
  }
}

function switchObjectTab(event) {
  const key = event.currentTarget.dataset.objectTab;
  const root = event.currentTarget.closest("#objects");
  root.querySelectorAll(".object-tab,.object-panel").forEach((element) => element.classList.remove("active"));
  event.currentTarget.classList.add("active");
  root.querySelector(`[data-object-panel="${key}"]`).classList.add("active");
  const filter = root.querySelector(".filter");
  if (filter) filter.dispatchEvent(new Event("input"));
}

function showPolicyConfig(event) {
  const policyId = event.currentTarget.dataset.policyId;
  const policy = currentModel()?.policies.find((item) => item.id === policyId);
  if (!policy) return;
  $("#configTitle").textContent = `Policy ${policy.id}${policy.name ? ` - ${policy.name}` : ""}`;
  $("#configBlock").textContent = policy.originalConfig;
  $("#configDialog").showModal();
}

function showPortConfig(event) {
  const portName = event.currentTarget.dataset.portName;
  const port = currentModel()?.ports.find((item) => item.name === portName);
  if (!port) return;
  $("#configTitle").textContent = `Interface - ${port.name}`;
  $("#configBlock").textContent = port.originalConfig;
  $("#configDialog").showModal();
}

function showObjectConfig(event) {
  const objectName = event.currentTarget.dataset.objectName;
  const object = currentModel()?.objectByName[objectName];
  if (!object) return;
  $("#configTitle").textContent = `${object.kind} - ${object.name}`;
  $("#configBlock").textContent = `${object.originalConfig}\n\nUsed by:\n${object.usedBy.length ? object.usedBy.map((item) => `- ${item}`).join("\n") : "- not referenced"}`;
  $("#configDialog").showModal();
}

function showSslPortalConfig(event) {
  const portalName = event.currentTarget.dataset.portalName;
  const portal = currentModel()?.sslvpn.portals.find((item) => item.name === portalName);
  if (!portal) return;
  $("#configTitle").textContent = `SSL VPN Portal - ${portal.name}`;
  $("#configBlock").textContent = portal.originalConfig;
  $("#configDialog").showModal();
}

function showSslRuleConfig(event) {
  const ruleId = event.currentTarget.dataset.ruleId;
  const rule = currentModel()?.sslvpn.authRules.find((item) => item.id === ruleId);
  if (!rule) return;
  $("#configTitle").textContent = `SSL VPN Authentication Rule - ${rule.id}`;
  $("#configBlock").textContent = rule.originalConfig;
  $("#configDialog").showModal();
}

function showSslGroupConfig(event) {
  const groupName = event.currentTarget.dataset.groupName;
  const group = currentModel()?.sslvpn.userGroupByName[groupName];
  if (!group) return;
  $("#configTitle").textContent = `User Group - ${group.name}`;
  $("#configBlock").textContent = group.originalConfig;
  $("#configDialog").showModal();
}

function showCertificateConfig(event) {
  const certName = event.currentTarget.dataset.certName;
  const cert = currentModel()?.certificates.find((item) => item.name === certName);
  if (!cert) return;
  $("#configTitle").textContent = `Certificate - ${cert.name}`;
  $("#configBlock").textContent = cert.originalConfig;
  $("#configDialog").showModal();
}

function showRouteConfig(event) {
  const routeId = event.currentTarget.dataset.routeId;
  const route = currentModel()?.routes.find((item) => item.id === routeId);
  if (!route) return;
  $("#configTitle").textContent = `Static Route - ${route.id}`;
  $("#configBlock").textContent = route.originalConfig;
  $("#configDialog").showModal();
}

function showVipConfig(event) {
  const vipName = event.currentTarget.dataset.vipName;
  const vip = currentModel()?.vipByName[vipName];
  if (!vip) return;
  $("#configTitle").textContent = `${vip.kind} - ${vip.name}`;
  $("#configBlock").textContent = `${vip.originalConfig}\n\nUsed by:\n${vip.usedBy.length ? vip.usedBy.map((item) => `- ${item}`).join("\n") : "- not referenced"}`;
  $("#configDialog").showModal();
}

function showSdwanZoneConfig(event) {
  const name = event.currentTarget.dataset.sdwanZone;
  const zone = currentModel()?.sdwan.zones.find((item) => item.name === name);
  if (!zone) return;
  $("#configTitle").textContent = `SD-WAN Zone - ${zone.name}`;
  $("#configBlock").textContent = zone.originalConfig;
  $("#configDialog").showModal();
}

function showSdwanMemberConfig(event) {
  const id = event.currentTarget.dataset.sdwanMemberId;
  const member = currentModel()?.sdwan.members.find((item) => item.id === id);
  if (!member) return;
  $("#configTitle").textContent = `SD-WAN Member - ${member.id}`;
  $("#configBlock").textContent = member.originalConfig;
  $("#configDialog").showModal();
}

function showSdwanHealthConfig(event) {
  const name = event.currentTarget.dataset.sdwanHealth;
  const check = currentModel()?.sdwan.healthChecks.find((item) => item.name === name);
  if (!check) return;
  $("#configTitle").textContent = `SD-WAN Health Check - ${check.name}`;
  $("#configBlock").textContent = check.originalConfig;
  $("#configDialog").showModal();
}

function showSdwanRuleConfig(event) {
  const id = event.currentTarget.dataset.sdwanRuleId;
  const rule = currentModel()?.sdwan.services.find((item) => item.id === id);
  if (!rule) return;
  $("#configTitle").textContent = `SD-WAN Rule - ${rule.name}`;
  $("#configBlock").textContent = rule.originalConfig;
  $("#configDialog").showModal();
}

$("#copyConfigBtn").addEventListener("click", async () => {
  const text = $("#configBlock").textContent;
  if (!text) return;
  await navigator.clipboard.writeText(text);
  $("#copyConfigBtn").textContent = "Copied";
  setTimeout(() => { $("#copyConfigBtn").textContent = "Copy"; }, 900);
});

function cssText() {
  return Array.from(document.styleSheets)
    .map((sheet) => {
      try {
        return Array.from(sheet.cssRules).map((rule) => rule.cssText).join("\n");
      } catch {
        return "";
      }
    })
    .join("\n");
}

function reportHtml(model) {
  const report = $("#report").cloneNode(true);
  report.querySelectorAll(".tabs, .filter").forEach((el) => el.remove());
  report.querySelectorAll(".tab-panel").forEach((panel) => panel.classList.add("active"));
  return `<!doctype html><html><head><meta charset="utf-8"><title>${escapeHtml(model.fileName)} report</title><style>${cssText()}</style></head><body><main>${report.outerHTML}</main></body></html>`;
}

function download(name, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function safeName(name) {
  return name.replace(/\.[^.]+$/, "").replace(/[^a-z0-9_-]+/gi, "_").slice(0, 80) || "fortinet_config";
}

function excelWorkbook(model) {
  const sheets = [
    ["Summary", [["Metric", "Value"], ["File", model.fileName], ["VDOM", model.vdomName], ["Interfaces", model.stats.interfaces], ["Policies", model.stats.policies], ["IPsec tunnels", model.stats.tunnels], ["Objects", model.stats.objects], ["VIP entries", model.stats.vips], ["Static routes", model.stats.routes], ["SD-WAN members", model.stats.sdwanMembers], ["SD-WAN rules", model.stats.sdwanRules], ["SSL VPN portals", model.stats.sslPortals], ["Certificates", model.stats.certificates]]],
    ["Ports", [["Name", "Alias", "Type", "Role", "IP", "Access", "Status", "Parent", "Members", "Original Config"], ...model.ports.map((p) => [p.name, p.alias, p.type, p.role, p.ip, p.allowaccess, p.status, p.parentInterface, p.members.join(", "), p.originalConfig])]],
    ["Policies", [["Order", "ID", "Name", "Action", "Source Interface", "Destination Interface", "Source", "Destination", "Service", "NAT", "IPS", "Comments"], ...model.policies.map((p) => [p.order, p.id, p.name, p.action, p.srcintf.join(", "), p.dstintf.join(", "), p.srcaddr.join(", "), p.dstaddr.join(", "), p.service.join(", "), p.nat, p.ips, p.comments])]],
    ["Objects", [["Name", "Kind", "Value", "Members", "Interface", "Used By"], ...model.objects.map((o) => [o.name, o.kind, o.value, o.members.join(", "), o.interface, o.usedBy.join(", ")])]],
    ["IPSec", [["Tunnel", "WAN", "Remote Gateway", "Mode", "Phase 1 Proposal", "Local ID", "Peer ID", "Phase 2", "Source", "Destination", "Phase 2 Proposal"], ...model.tunnels.flatMap((t) => (t.phase2.length ? t.phase2 : [{}]).map((p2) => [t.name, t.interface, t.remoteGw, t.mode, t.proposal, t.localid, t.peerid, p2.name || "", p2.srcName || p2.srcSubnet || "", p2.dstName || p2.dstSubnet || "", p2.proposal || ""]))]],
    ["Routes", [["ID", "Destination", "Gateway", "Device", "Distance", "Priority", "Status", "Comment"], ...model.routes.map((r) => [r.id, r.dst, r.gateway, r.device, r.distance, r.priority, r.status, r.comment])]],
    ["VIP", [["Name", "Kind", "External", "Mapped", "Interface", "Port Forward", "Protocol", "External Port", "Mapped Port", "Members", "Used By"], ...model.vips.map((v) => [v.name, v.kind, v.extip, v.mappedip, v.extintf, v.portforward, v.protocol, v.extport, v.mappedport, v.members.join(", "), v.usedBy.join(", ")])]],
    ["SD-WAN Members", [["ID", "Interface", "Zone", "Gateway", "Source", "Cost", "Status"], ...model.sdwan.members.map((m) => [m.id, m.interface, m.zone, m.gateway, m.source, m.cost, m.status])]],
    ["SD-WAN Health", [["Name", "Server", "Protocol", "Interval", "Members"], ...model.sdwan.healthChecks.map((h) => [h.name, h.server.join(", "), h.protocol, h.interval, h.members.join(", ")])]],
    ["SD-WAN Rules", [["ID", "Name", "Mode", "Status", "Source", "Destination", "Health Check", "Priority Members", "Cost Factor"], ...model.sdwan.services.map((s) => [s.id, s.name, s.mode, s.status, s.src.join(", "), s.dst.join(", "), s.healthCheck, s.priorityMembers.join(", "), s.linkCostFactor])]],
    ["SSL VPN", [
      ["Type", "Name/Rule", "Value 1", "Value 2", "Value 3"],
      ["Settings", "Port", model.sslvpn.settings.port, "Server Certificate", model.sslvpn.settings.servercert],
      ["Settings", "Source Interface", model.sslvpn.settings.sourceInterface.join(", "), "Default Portal", model.sslvpn.settings.defaultPortal],
      ...model.sslvpn.portals.map((p) => ["Portal", p.name, `Tunnel: ${p.tunnelMode}`, `Pools: ${p.ipPools.join(", ")}`, `Split: ${p.splitTunneling}`]),
      ...model.sslvpn.authRules.map((r) => ["Authentication Rule", r.id, `Groups: ${r.groups.join(", ")}`, `Portal: ${r.portal}`, `Source: ${r.sourceAddress.join(", ")}`]),
      ...model.sslvpn.userGroups.map((g) => ["User Group", g.name, g.members.join(", "), "", ""]),
    ]],
    ["Certificates", [["Name", "Kind", "Range", "Source", "Certificate", "Private Key", "Comments"], ...model.certificates.map((c) => [c.name, c.kind, c.range, c.source, c.hasCertificate ? "present" : "", c.hasPrivateKey ? "present" : "", c.comments])]],
  ];

  const xmlCell = (cell) => `<Cell><Data ss:Type="${typeof cell === "number" ? "Number" : "String"}">${escapeHtml(cell)}</Data></Cell>`;
  const xmlRow = (row, index) => `<Row${index === 0 ? ' ss:StyleID="header"' : ""}>${row.map(xmlCell).join("")}</Row>`;
  const worksheets = sheets.map(([name, rows]) => `
    <Worksheet ss:Name="${escapeHtml(name)}">
      <Table>${rows.map(xmlRow).join("")}</Table>
      <WorksheetOptions xmlns="urn:schemas-microsoft-com:office:excel"><FreezePanes/><FrozenNoSplit/><SplitHorizontal>1</SplitHorizontal><TopRowBottomPane>1</TopRowBottomPane><ActivePane>2</ActivePane></WorksheetOptions>
    </Worksheet>
  `).join("");

  return `<?xml version="1.0"?>
<?mso-application progid="Excel.Sheet"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet"
 xmlns:o="urn:schemas-microsoft-com:office:office"
 xmlns:x="urn:schemas-microsoft-com:office:excel"
 xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">
  <Styles>
    <Style ss:ID="header"><Font ss:Bold="1"/><Interior ss:Color="#D9EAF7" ss:Pattern="Solid"/></Style>
  </Styles>
  ${worksheets}
</Workbook>`;
}

function analyze(text, fileName = "pasted-config.conf") {
  if (!text.trim()) return alert("Choose or paste a Fortinet config first.");
  state.fileName = fileName;
  state.report = parseConfig(text, fileName);
  state.activeVdom = state.report.vdoms.root ? "root" : state.report.vdomNames[0];
  renderVdomSelector();
  renderModel(currentModel());
}

function renderVdomSelector() {
  const select = $("#vdomSelect");
  select.innerHTML = state.report.vdomNames
    .map((name) => `<option value="${escapeHtml(name)}"${name === state.activeVdom ? " selected" : ""}>${escapeHtml(name)}</option>`)
    .join("");
  select.disabled = state.report.vdomNames.length <= 1;
}

$("#fileInput").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  $("#pasteBox").value = await file.text();
  analyze($("#pasteBox").value, file.name);
});

$(".drop-zone").addEventListener("dragover", (event) => {
  event.preventDefault();
  event.currentTarget.classList.add("dragging");
});

$(".drop-zone").addEventListener("dragleave", (event) => {
  event.currentTarget.classList.remove("dragging");
});

$(".drop-zone").addEventListener("drop", async (event) => {
  event.preventDefault();
  event.currentTarget.classList.remove("dragging");
  const file = event.dataTransfer.files[0];
  if (!file) return;
  $("#pasteBox").value = await file.text();
  analyze($("#pasteBox").value, file.name);
});

$("#analyzeBtn").addEventListener("click", () => analyze($("#pasteBox").value));
$("#demoBtn").addEventListener("click", () => $("#pasteDialog").showModal());
$("#usePasteBtn").addEventListener("click", () => {
  $("#pasteBox").value = $("#dialogPaste").value;
  analyze($("#pasteBox").value);
});

$$(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    $$(".tab,.tab-panel").forEach((el) => el.classList.remove("active"));
    tab.classList.add("active");
    $(`#${tab.dataset.tab}`).classList.add("active");
  });
});

$("#vdomSelect").addEventListener("change", (event) => {
  state.activeVdom = event.target.value;
  renderModel(currentModel());
});

$("#htmlBtn").addEventListener("click", () => download(`${safeName(state.fileName)}_${safeName(state.activeVdom)}_report.html`, reportHtml(currentModel()), "text/html;charset=utf-8"));
$("#excelBtn").addEventListener("click", () => download(`${safeName(state.fileName)}_${safeName(state.activeVdom)}_report.xls`, excelWorkbook(currentModel()), "application/vnd.ms-excel;charset=utf-8"));
$("#pdfBtn").addEventListener("click", () => {
  const win = window.open("", "_blank");
  win.document.write(reportHtml(currentModel()));
  win.document.close();
  win.focus();
  setTimeout(() => win.print(), 300);
});
