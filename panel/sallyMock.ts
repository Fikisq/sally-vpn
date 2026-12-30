import { nodes, records, backups, state } from './sally';
if (localStorage.getItem('sidebar-pinned') === null) localStorage.setItem('sidebar-pinned', 'true');
if (!location.hash) location.hash = '/panel/inbounds';
window.X_UI_BASE_PATH = '/';
window.X_UI_CUR_VER = '3.13.0 · Макет';
window.fetch = async (input, init) => {
  const url = new URL(String(input), 'https://mock.test/');
  const path = decodeURIComponent(url.pathname.split('/api/').pop() || '');
  const users = state.people;
  let obj: unknown = [];
  const method = init?.method ?? 'GET';
  if (path.includes('csrf-token')) return Response.json({ success: true, obj: 'demo' });
  if (path === 'nodes/list') obj = nodes;
  else if (path === 'nodes/overview') {
    const counts = {
      activeCount: 0,
      clientCount: 0,
      depletedCount: 0,
      disabledCount: 0,
      inboundCount: 0,
      onlineCount: 0,
    };
    obj = {
      nodes: nodes.map((n) => ({ ...n, xrayState: 'running', panelVersion: '3.13.0' })),
      master: { counts, panelVersion: '3.13.0', xrayState: 'running' },
      fleet: {
        ...counts,
        inboundCount: 4,
        clientCount: users.length,
        activeCount: users.length,
        onlineCount: 2,
      },
    };
  } else if (path === 'hosts/list') obj = backups;
  else if (
    path === 'inbounds/summary' ||
    path === 'inbounds/options' ||
    path === 'inbounds/list/slim'
  )
    obj = records();
  else if (path === 'clients/list/paged') {
    const items = users.filter((x) => x.email.includes(url.searchParams.get('search') || ''));
    obj = {
      total: users.length,
      filtered: items.length,
      items,
      page: 1,
      pageSize: 25,
      groups: ['Sally'],
      summary: {
        total: users.length,
        active: users.length,
        onlineCount: 2,
        online: ['anna', 'ivan'],
        depleted: [],
        expiring: [],
        deactive: [],
      },
    };
  } else if (path === 'clients/list') obj = users;
  else if (path.includes('clients/get/')) {
    const client = users.find((p) => path.endsWith('/' + p.email));
    obj = { client, inboundIds: client?.inboundIds, externalLinks: [] };
  } else if (path === 'setting/defaultSettings' || path === 'setting/all')
    obj = { subEnable: true, subJsonEnable: true, pageSize: 25 };
  else if (path === 'sub-balancers' && method === 'GET') obj = state.profiles;
  else if (path === 'clients/onlines') obj = ['anna', 'ivan'];
  else if (
    path.includes('clients/') &&
    ['lastOnline', 'activeInbounds', 'onlinesByGuid'].includes(path.split('/').pop()!)
  )
    obj = {};
  else if (method !== 'GET' && !path.startsWith('clients/'))
    return Response.json({ success: false, msg: 'Демонстрационный режим', obj: null });
  return Response.json({ success: true, msg: '', obj });
};
