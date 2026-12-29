import net from "node:net";

const MASK32 = 0xffffffffn;
const MASK128 = (1n << 128n) - 1n;

export function ipv4ToBigInt(ip) {
  const parts = String(ip).trim().split(".");
  if (parts.length !== 4) throw new Error(`Invalid IPv4 address: '${ip}'`);
  let acc = 0n;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) throw new Error(`Invalid IPv4 octet: '${ip}'`);
    const n = Number(p);
    if (n < 0 || n > 255) throw new Error(`Invalid IPv4 octet: '${ip}'`);
    acc = (acc << 8n) | BigInt(n);
  }
  return acc;
}

export function bigIntToIpv4(val) {
  const v = BigInt(val) & MASK32;
  return [
    Number((v >> 24n) & 255n),
    Number((v >> 16n) & 255n),
    Number((v >> 8n) & 255n),
    Number(v & 255n),
  ].join(".");
}

export function ipv6ToBigInt(ip) {
  const raw = String(ip).trim().toLowerCase();
  if (!net.isIPv6(raw)) throw new Error(`Invalid IPv6 address: '${ip}'`);
  const halves = raw.split("::");
  if (halves.length > 2) throw new Error(`Invalid IPv6 address: '${ip}'`);
  const expandSide = (side) => {
    if (!side) return [];
    const tokens = side.split(":");
    const out = [];
    for (const tok of tokens) {
      if (tok.includes(".")) {
        const v4 = ipv4ToBigInt(tok);
        out.push(Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn));
      } else {
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };
  const left = expandSide(halves[0]);
  const right = halves.length === 2 ? expandSide(halves[1]) : [];
  const zeros = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (zeros < 0 || left.length + zeros + right.length !== 8) {
    throw new Error(`Invalid IPv6 address: '${ip}'`);
  }
  const groups = [...left, ...Array(zeros).fill(0), ...right];
  let acc = 0n;
  for (const g of groups) {
    acc = (acc << 16n) | BigInt(g & 0xffff);
  }
  return acc;
}

export function bigIntToIpv6(val) {
  const v = BigInt(val) & MASK128;
  const groups = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(Number((v >> BigInt(i * 16)) & 0xffffn));
  }
  // Compress longest run of >= 2 zeros (RFC 5952)
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return groups.map((g) => g.toString(16)).join(":");
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
  return `${left}::${right}`;
}

export function parseCidr(raw) {
  const s = String(raw || "").trim();
  const [addrStr, prefixStr] = s.split("/");
  if (!addrStr) throw new Error(`Invalid IPv4/IPv6 CIDR: '${raw}'`);
  const ver = net.isIP(addrStr);
  if (ver !== 4 && ver !== 6) throw new Error(`Invalid IPv4/IPv6 CIDR: '${raw}'`);
  const maxBits = ver === 4 ? 32 : 128;
  const prefix = prefixStr === undefined ? maxBits : Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxBits) {
    throw new Error(`Invalid prefix length in CIDR: '${raw}'`);
  }
  const bits = BigInt(maxBits);
  const fullMask = ver === 4 ? MASK32 : MASK128;
  const mask = prefix === 0 ? 0n : (fullMask << (bits - BigInt(prefix))) & fullMask;
  const ipInt = ver === 4 ? ipv4ToBigInt(addrStr) : ipv6ToBigInt(addrStr);
  const network = ipInt & mask;
  const broadcast = network | (fullMask ^ mask);
  const networkStr = ver === 4 ? bigIntToIpv4(network) : bigIntToIpv6(network);
  const netmaskStr = ver === 4 ? bigIntToIpv4(mask) : bigIntToIpv6(mask);
  return {
    version: ver,
    prefix,
    mask,
    network,
    broadcast,
    networkAddress: networkStr,
    netmask: netmaskStr,
    cidr: `${networkStr}/${prefix}`,
  };
}

export function cidrsOverlap(a, b) {
  const na = typeof a === "string" ? parseCidr(a) : a;
  const nb = typeof b === "string" ? parseCidr(b) : b;
  if (na.version !== nb.version) return false;
  return na.network <= nb.broadcast && nb.network <= na.broadcast;
}

export function cidrContainsIp(cidr, ipStr) {
  const n = typeof cidr === "string" ? parseCidr(cidr) : cidr;
  const ver = net.isIP(String(ipStr).trim());
  if (ver !== n.version) return false;
  const val = ver === 4 ? ipv4ToBigInt(ipStr) : ipv6ToBigInt(ipStr);
  return val >= n.network && val <= n.broadcast;
}

export function classifyCidr(cidr) {
  const n = parseCidr(cidr);
  if (n.version === 4) return "ipv4";
  const ula = parseCidr("fc00::/7");
  if (n.network >= ula.network && n.broadcast <= ula.broadcast) return "ipv6-ula";
  const gua = parseCidr("2000::/3");
  if (n.network >= gua.network && n.broadcast <= gua.broadcast) return "ipv6-gua";
  return "ipv6-other";
}

export function normalizeCidrs(cidrs) {
  const out = [];
  const seen = new Set();
  for (const raw of cidrs || []) {
    const item = String(raw || "").trim();
    if (!item) continue;
    const canon = parseCidr(item).cidr;
    if (!seen.has(canon)) {
      seen.add(canon);
      out.push(canon);
    }
  }
  return out;
}

export function nthHost(cidr, offset) {
  const n = typeof cidr === "string" ? parseCidr(cidr) : cidr;
  const addr = n.network + BigInt(offset);
  return n.version === 4 ? bigIntToIpv4(addr) : bigIntToIpv6(addr);
}
