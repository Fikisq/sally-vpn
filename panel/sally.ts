import type { SubBalancer } from '@/schemas/subBalancer';
export type Profile = SubBalancer & { members: string[]; reserve?: number; formats?: string[] };
const key = 'sally-313-demo-v1';
export const nodes = ['Германия', 'Нидерланды', 'Финляндия'].map((name, i) => ({
  name,
  id: i + 1,
  enable: true,
  status: 'online',
  address: 'node' + (i + 1) + '.test',
  scheme: 'https',
  port: 8443,
}));
const defaults = {
  people: ['anna', 'ivan', 'alex', 'sofia', 'max'].map((email, i) => ({
    email,
    id: i + 1,
    enable: true,
    subId: 'demo-' + i,
    uuid: '00000000-0000-4000-8000-00000000000' + i,
    inboundIds: [[1, 2, 3, 4], [1, 2], [2, 3], [4], [1, 3, 4]][i],
    group: 'Sally',
    comment: 'Демо',
    totalGB: 0,
    expiryTime: 0,
  })),
  profiles: [
    {
      id: 1,
      remark: 'Автовыбор',
      enabled: true,
      inboundIds: [1, 2, 3],
      members: ['anna', 'ivan'],
      strategy: 'leastLoad',
      sortOrder: 1,
      reserve: 1,
      formats: ['Incy', 'Happ', 'v2rayTun'],
    },
  ] as Profile[],
};
export const state: typeof defaults = JSON.parse(localStorage.getItem(key) || 'null') ?? defaults;
export function persist() {
  localStorage.setItem(key, JSON.stringify(state));
}
export function setClient(email: string, newEmail: string, ids: number[], groups: number[]) {
  let person = state.people.find((p) => p.email === email);
  if (!person) {
    person = {
      ...defaults.people[0],
      id: Date.now(),
      email: newEmail,
      subId: 'demo-' + Date.now(),
      uuid: crypto.randomUUID(),
    };
    state.people.push(person);
  }
  person.email = newEmail;
  person.inboundIds = ids;
  for (const g of state.profiles) {
    g.members = g.members.filter((x) => x !== email && x !== newEmail);
    if (groups.includes(g.id)) g.members.push(newEmail);
  }
  persist();
}
export const records = () =>
  [...nodes.map((n) => n.name), 'Финляндия · Игры'].map((remark, i) => {
    const id = i + 1,
      total = state.people.filter((p) => p.inboundIds.includes(id)).length;
    return {
      id,
      remark,
      tag: 'inbound-' + id,
      nodeId: Math.min(id, 3),
      enable: true,
      port: i === 3 ? 22443 : 21443,
      protocol: i === 3 ? 'hysteria' : 'vless',
      network: ['tcp', 'xhttp', 'tcp', 'hysteria'][i],
      security: 'tls',
      counts: { active: total, disabled: 0, depleted: 0, expiring: 0, total },
      online: Math.min(total, 1),
      onlineAttribution: 'node',
      originNodeGuid: '',
      up: 419838372 * (4 - i),
      down: 6298124380 * (4 - i),
      total: 0,
      expiryTime: 0,
      udpSupported: true,
      trafficReset: 'never',
      trafficResetDay: 0,
      shareAddr: '',
      shareAddrStrategy: 'node',
      subSortIndex: id + 1,
      excludeFromSub: false,
      listen: '',
      lastTrafficResetTime: 0,
    };
  });
export const backups = nodes.map((n) => ({
  groupId: 'demo' + n.id,
  inboundIds: [n.id],
  hosts: ['reserve' + n.id + '.test'],
  remark: 'Запас ' + n.name,
  port: 21500 + n.id,
  security: 'same',
}));
export function eligible(p: Profile, ids: number[]) {
  const n = p.inboundIds.filter((i) => ids.includes(i));
  return n.length + (p.reserve && ids.includes(p.reserve) ? 1 : 0) >= 2 && n.length > 0;
}
