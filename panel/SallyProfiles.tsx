import { useState } from 'react';
import {
  Button,
  Dropdown,
  Switch,
  Tag,
  Space,
  Modal,
  Select,
  Form,
  Tooltip,
  Typography,
  Alert,
  Checkbox,
  message,
  type TableColumnType,
} from 'antd';
import {
  ThunderboltOutlined,
  EditOutlined,
  MoreOutlined,
  TeamOutlined,
  DeleteOutlined,
  EyeOutlined,
} from '@ant-design/icons';
import type { DBInboundRecord } from './pages/inbounds/list/types';
import SubBalancerFormModal from './pages/settings/SubBalancerFormModal';
import { state, records, eligible, persist, nodes, type Profile } from './sally';
const apps = ['Incy', 'Happ', 'v2rayTun', 'Hiddify'];
const clientOptions = () => state.people.map((p) => ({ label: p.email, value: p.email }));
export function useSally(
  columns: TableColumnType<DBInboundRecord>[],
  search: string,
  node: number | 'all',
) {
  const [profiles, update] = useState(state.profiles);
  const [active, set] = useState<Profile>();
  const [mode, open] = useState('');
  const [person, choose] = useState('');
  const [app, client] = useState('Incy');
  const [api, holder] = message.useMessage();
  const show = (p: Profile, m: string) => {
    set({ ...p });
    open(m);
    choose(p.members[0] || state.people[0]?.email || '');
  };
  const close = () => {
    open('');
    set(undefined);
  };
  const commit = (next: Profile[]) => {
    state.profiles = next;
    persist();
    update(next);
    close();
    api.success('Сохранено в макете');
  };
  const save = (p: Profile) => {
    const name = p.remark.trim();
    if (
      !name ||
      profiles.some((q) => q.id !== p.id && q.remark.toLowerCase() === name.toLowerCase())
    ) {
      api.warning('Укажите уникальное название');
      return;
    }
    if (!p.inboundIds.length || p.inboundIds.length + (p.reserve ? 1 : 0) < 2) {
      api.warning('Выберите минимум два адреса, включая основной');
      return;
    }
    const id = p.id || Math.max(0, ...profiles.map((x) => x.id)) + 1;
    commit(
      [...profiles.filter((q) => q.id !== id), { ...p, remark: name, id }].sort(
        (a, b) => a.sortOrder - b.sortOrder,
      ),
    );
  };
  const create = () =>
    show(
      {
        id: 0,
        remark: '',
        enabled: true,
        inboundIds: [],
        members: [],
        strategy: 'leastLoad',
        formats: apps.slice(0, 3),
        sortOrder: profiles.length + 1,
      },
      'edit',
    );
  const visible = profiles.filter(
    (x) =>
      (node === 'all' || records().some((r) => r.nodeId === node && x.inboundIds.includes(r.id))) &&
      [x.remark, 'автовыбор', 'leastLoad', ...x.members]
        .join(' ')
        .toLowerCase()
        .includes(search.trim().toLowerCase()),
  );
  const rows: DBInboundRecord[] = visible.map((x) => ({
    id: -x.id,
    enable: x.enabled,
    remark: x.remark,
    subSortIndex: x.sortOrder,
    port: 0,
    protocol: 'leastLoad',
    up: 0,
    down: 0,
    total: 0,
    expiryTime: 0,
    _expiryTime: null,
    settings: {},
    streamSettings: {},
  }));
  const actions = (x: Profile) => (
    <Space size={2}>
      <Button
        size="small"
        type="text"
        aria-label={'Изменить ' + x.remark}
        icon={<EditOutlined />}
        onClick={() => show(x, 'edit')}
      />
      <Dropdown
        trigger={['click']}
        menu={{
          items: [
            { key: 'members', icon: <TeamOutlined />, label: 'Назначить клиентам' },
            { key: 'preview', icon: <EyeOutlined />, label: 'Проверить выдачу' },
            { key: 'delete', danger: true, icon: <DeleteOutlined />, label: 'Удалить' },
          ],
          onClick: (e) => show(x, e.key),
        }}
      >
        <Button aria-label={'Меню ' + x.remark} type="text" size="small" icon={<MoreOutlined />} />
      </Dropdown>
    </Space>
  );
  function cell(key: string, x: Profile) {
    switch (key) {
      case 'id':
        return 'A' + x.id;
      case 'action':
        return actions(x);
      case 'enable':
        return (
          <Switch
            aria-label={'Включить ' + x.remark}
            checked={x.enabled}
            onChange={(enabled) => save({ ...x, enabled })}
          />
        );
      case 'remark':
        return (
          <Typography.Link onClick={() => show(x, 'edit')}>
            <ThunderboltOutlined /> {x.remark}
          </Typography.Link>
        );
      case 'node':
        return (
          <Tooltip
            title={records()
              .filter((r) => x.inboundIds.includes(r.id))
              .map((r) => r.remark)
              .join(', ')}
          >
            <Tag color="blue">
              {x.inboundIds.length} осн.{x.reserve ? ' + 1 рез.' : ''}
            </Tag>
          </Tooltip>
        );
      case 'subSortIndex':
        return x.sortOrder;
      case 'protocol':
        return <Tag color="purple">leastLoad</Tag>;
      case 'clients':
        return (
          <Button
            size="small"
            type="link"
            aria-label={'Назначить ' + x.remark}
            icon={<TeamOutlined />}
            onClick={() => show(x, 'members')}
          >
            {x.members.length} · Назначить
          </Button>
        );
      default:
        return '—';
    }
  }
  const mixed = columns.map((c) => ({
    ...c,
    render: (value: unknown, row: DBInboundRecord, i: number) =>
      row.id < 0
        ? cell(
            String(c.key),
            profiles.find((x) => x.id === -row.id)!,
          )
        : c.render
          ? c.render(value, row, i)
          : (value as string),
  }));
  const mobile = visible.map((g) => (
    <div className="inbound-card" key={g.id}>
      <div className="card-head">
        {cell('remark', g)}
        {actions(g)}
      </div>
      <Space wrap>
        {cell('enable', g)}
        {cell('protocol', g)}
        {cell('clients', g)}
      </Space>
    </div>
  ));
  const selected = state.people.find((p) => p.email === person);
  const permitted =
    active &&
    selected &&
    active.enabled &&
    active.members.includes(person) &&
    eligible(active, selected.inboundIds) &&
    active.formats?.includes(app);
  const extras = active && (
    <>
      <Form.Item label="Резервный адрес из Hosts">
        <Select
          allowClear
          placeholder="Без резерва"
          value={active.reserve}
          options={nodes.map((n) => ({ label: 'Запас ' + n.name, value: n.id }))}
          onChange={(reserve) => set({ ...active, reserve })}
        />
      </Form.Item>
      <Form.Item label="Назначить клиентам">
        <Select
          mode="multiple"
          options={clientOptions()}
          value={active.members}
          onChange={(members) => set({ ...active, members })}
        />
      </Form.Item>
      <Form.Item
        label="Выдавать в Xray JSON"
        extra="Для остальных приложений остаются обычные ссылки. Совместимость ядра требует проверки."
      >
        <Checkbox.Group
          options={apps}
          value={active.formats}
          onChange={(formats) => set({ ...active, formats: formats.map(String) })}
        />
      </Form.Item>
    </>
  );
  const dialogs = (
    <>
      {holder}
      {active && (
        <>
          {mode === 'edit' && (
            <SubBalancerFormModal
              open
              sally={extras}
              balancer={active.id ? profiles.find((x) => x.id === active.id)! : null}
              onClose={close}
              onConfirm={(v) => save({ ...active, ...v, strategy: 'leastLoad' })}
            />
          )}
          <Modal
            open={mode === 'members'}
            title={'Назначить · ' + active.remark}
            okText="Сохранить"
            cancelText="Отмена"
            onCancel={close}
            onOk={() => save(active)}
          >
            <Typography.Paragraph>
              В профиль попадут только разрешённые клиенту адреса. Нужны минимум два адреса, включая
              основной.
            </Typography.Paragraph>
            <Space>
              <Button
                type="link"
                onClick={() => set({ ...active, members: state.people.map((p) => p.email) })}
              >
                Все
              </Button>
              <Button type="link" onClick={() => set({ ...active, members: [] })}>
                Очистить
              </Button>
            </Space>
            {state.people.map((p) => (
              <div
                key={p.email}
                style={{ display: 'flex', justifyContent: 'space-between', paddingBlock: 7 }}
              >
                <Checkbox
                  checked={active.members.includes(p.email)}
                  onChange={(e) =>
                    set({
                      ...active,
                      members: e.target.checked
                        ? [...active.members, p.email]
                        : active.members.filter((s) => s !== p.email),
                    })
                  }
                >
                  {p.email}
                </Checkbox>
                <Tag color={eligible(active, p.inboundIds) ? 'green' : 'orange'}>
                  {eligible(active, p.inboundIds) ? 'Доступно' : 'Недостаточно адресов'}
                </Tag>
              </div>
            ))}
          </Modal>
          <Modal
            open={mode === 'delete'}
            title="Удалить автовыбор?"
            okText="Удалить"
            okButtonProps={{ danger: true }}
            cancelText="Отмена"
            onCancel={close}
            onOk={() => commit(profiles.filter((p) => p.id !== active.id))}
          >
            {active.remark} исчезнет у назначенных клиентов. Входящие и их настройки сохранятся.
          </Modal>
          <Modal open={mode === 'preview'} title="Проверить выдачу" onCancel={close} footer={null}>
            <Form layout="vertical">
              <Form.Item label="Клиент">
                <Select options={clientOptions()} value={person} onChange={choose} />
              </Form.Item>
              <Form.Item label="Приложение">
                <Select options={apps.map((value) => ({ value }))} value={app} onChange={client} />
              </Form.Item>
            </Form>
            <Alert
              type={permitted ? 'success' : 'info'}
              showIcon
              title={permitted ? '⚡ ' + active.remark + ' · Xray JSON' : 'Без автовыбора'}
              description={
                permitted
                  ? records()
                      .filter(
                        (r) =>
                          selected?.inboundIds.includes(r.id) && active.inboundIds.includes(r.id),
                      )
                      .map((r) => r.remark)
                      .concat(
                        active.reserve && selected?.inboundIds.includes(active.reserve)
                          ? ['Запас ' + nodes[active.reserve - 1].name]
                          : [],
                      )
                      .join(' · ')
                  : !active.enabled
                    ? 'Группа выключена'
                    : !active.members.includes(person)
                      ? 'Группа не назначена'
                      : !active.formats?.includes(app)
                        ? 'Обычные ссылки для этого приложения'
                        : 'Недостаточно разрешённых подключений'
              }
            />
            <Typography.Paragraph type="secondary" style={{ marginTop: 16 }}>
              Модель ответа панели. На устройстве не проверено.
            </Typography.Paragraph>
          </Modal>
        </>
      )}
    </>
  );
  return { mixed, rows, mobile, dialogs, create };
}
