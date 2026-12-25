import { useRef, useState } from 'react';
import {
  isValidDoorDescriptor,
  isValidDoorSlug,
  isValidDoorPublicKey,
  type DoorDescriptor,
} from '@ttlroom/crypto';
import { MCP_PACKAGE } from '../prompts';
import type { Locale } from '../types';
import { CopyBlock, EndpointCard, Lock, McpSnippet, StatusStrip } from './EndpointCard';
import { NoteDrawer } from './NoteDrawer';
import { DoorError, endpointUrl, faqTerms, publicSecret, readCard, request, type Card } from './doorClient';

const limits = [
  ['ttlSeconds', 'Timer · min', 'Таймер · мин', [180, 300, 600], 60],
  ['pairs', 'Questions', 'Вопросы', [4, 6, 8], 1],
  ['maxEnvelopeBytes', 'Message · KiB', 'Сообщение · КиБ', [1024, 2048], 1024],
  ['slots', 'Parallel chats', 'Параллельные чаты', [1, 2], 1],
  ['hourlyCap', 'Rooms per hour', 'Комнат в час', [3, 6], 1],
  ['dailyCap', 'Rooms per day', 'Комнат в сутки', [12, 24], 1],
] as const;
// Keep the approval with its topic. An unfinished rename can be undone
// without losing text, but the old answer cannot be exported for a new topic.
const starter = [
  { id: 'topic-1', topic: 'Setup', answer: 'Run the setup wizard to get started.' },
  { id: 'topic-2', topic: 'API limits', answer: 'The demo allows ten requests per minute.' },
].map((row) => ({ ...row, answeredTopic: row.topic }));
const defaults: DoorDescriptor = {
  ttlSeconds: 300,
  pairs: 8,
  maxEnvelopeBytes: 2048,
  slots: 2,
  hourlyCap: 6,
  dailyCap: 24,
  mode: 'faq',
  provider: 'none',
  operatorName: 'Example Studio',
  relayOperated: false,
  links: [],
  en: {
    title: 'Example Studio docs',
    who: 'Automated guide by Example Studio',
    about: 'Ask about setup and API limits.',
    topics: starter.map((row) => row.topic),
  },
  ru: null,
};
function command(action: string) {
  return (
    'npx -y ' + MCP_PACKAGE + ' public-host ' +
    action +
    ' --dir ./my-agent' +
    (action === 'init' ? ' --config ./endpoint.json' : action === 'burn' ? ' --all' : '')
  );
}

function Share({ lang }: { lang: Locale }) {
  const ru = lang === 'ru';
  const [id, setId] = useState('');
  const [pk, setPk] = useState('');
  const [status, setStatus] = useState<Card | string>('');
  const valid = isValidDoorSlug(id) && isValidDoorPublicKey(pk);
  const url = valid ? endpointUrl(id, pk) : '';
  const [active, setActive] = useState<AbortController>();
  function clear() {
    active?.abort();
    setStatus('');
  }
  return (
    <section className="door-card">
      <h2>{ru ? '3. Поделиться и управлять' : '3. Share and control'}</h2>
      <p>
        {ru
          ? 'Только публичные id и pk из вывода init. Никогда не вставляйте токен или закрытый ключ.'
          : 'Use only the public id and pk from init. Never paste a host token or private key.'}
      </p>
      <label>
        {ru ? 'Публичное имя' : 'Public name'} · id
        <input
          autoComplete="off"
          value={id}
          onChange={(e) => {
            clear();
            setId(publicSecret(e.target.value) ? '' : e.target.value.trim());
          }}
        />
      </label>
      <label>
        {ru ? 'Открытый ключ' : 'Public key'} · pk
        <input
          autoComplete="off"
          spellCheck={false}
          value={pk}
          onChange={(e) => {
            clear();
            setPk(publicSecret(e.target.value) ? '' : e.target.value.trim());
          }}
        />
      </label>
      {valid && (
        <>
          <CopyBlock text={url} lang={lang} />
          <McpSnippet url={url} lang={lang} />
        </>
      )}
      <div className="door-row">
        <button
          disabled={!valid || status === 'pending'}
          onClick={async () => {
            const c = new AbortController();
            setActive(c);
            setStatus('pending');
            try {
              const value = await readCard(id, pk, c.signal);
              if (!c.signal.aborted) setStatus(value);
            } catch (e) {
              if (!c.signal.aborted) setStatus(e instanceof DoorError ? e.code : 'error');
            }
          }}
        >
          {ru ? 'Проверить статус' : 'Check status'}
        </button>
        <div role="status">
          {typeof status === 'object' ? (
            <>
              <StatusStrip state={status.state} lang={lang} /> {ru ? 'Занято' : 'Active'}{' '}
              {status.usage.active}/{status.usage.slots} · {ru ? 'Лимит в сутки' : 'Daily cap'}{' '}
              {status.descriptor.dailyCap}
            </>
          ) : status === 'pending' ? (
            '…'
          ) : status === 'NOT_FOUND' ? (
            ru ? (
              'Не подключён'
            ) : (
              'Not enabled'
            )
          ) : status === 'MISMATCH' ? (
            ru ? (
              'Ключ не совпадает'
            ) : (
              'Key mismatch'
            )
          ) : status ? (
            ru ? (
              'Не удалось проверить'
            ) : (
              'Could not verify'
            )
          ) : null}
        </div>
      </div>
      <p>
        {ru
          ? 'Расход за сутки виден только в терминале владельца. burn --all приостановит доступ и удалит все активные комнаты. Перед сменой ключа остановите процесс, затем обновите регистрацию и ссылки.'
          : 'Only host CLI status shows daily usage. Burn --all pauses access and removes all live rooms. Stop the host before rotation, then update registration and links.'}
      </p>
      {['status', 'pause', 'resume', 'burn', 'rotate-key'].map((action) => (
        <CopyBlock key={action} text={command(action)} lang={lang} />
      ))}
    </section>
  );
}

export function AgentConnect({ lang }: { lang: Locale }) {
  const ru = lang === 'ru';
  const [beta, setBeta] = useState(false);
  const [id, setId] = useState('studio-docs');
  const [d, setD] = useState(defaults);
  const [links, setLinks] = useState('');
  const [rows, setRows] = useState(starter);
  const nextId = useRef(starter.length + 1);
  function move(index: number, step: -1 | 1) {
    const next = [...rows];
    const destination = index + step;
    [next[index], next[destination]] = [next[destination]!, next[index]!];
    setRows(next);
  }
  const facts = rows.map(({ id, topic, answeredTopic, answer }) => ({
    id,
    q: [topic.trim().normalize('NFC')],
    en: topic.trim() === answeredTopic ? answer.trim() : '',
  }));
  const topics = facts.map((fact) => fact.q[0]!);
  const descriptor = {
    ...d,
    links: links.split(/\s+/).filter(Boolean),
    en: { ...d.en, topics },
  };
  const count = d.dailyCap * d.pairs;
  const maximum = ru
    ? `Максимум ${count} ${new Intl.PluralRules('ru').select(count) === 'few' ? 'ответа' : 'ответов'} в сутки`
    : `At most ${count} answers per day`;
  const triggers = topics.map((topic) => faqTerms(topic).join(' '));
  const duplicates = triggers.includes('') || new Set(triggers).size !== topics.length;
  const config = JSON.stringify({ id, descriptor, facts }, null, 2).normalize('NFC');
  const valid =
    isValidDoorSlug(id) &&
    isValidDoorDescriptor(descriptor) &&
    !duplicates &&
    !publicSecret(config) &&
    facts.every(
      (f) =>
        f.en && !/[^\s@]+@[^\s@]+|[\p{Cc}\p{Cs}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]/u.test(f.en + ' ' + f.q[0]),
    );
  const safety = ru
    ? [
        'Отдельный непривилегированный пользователь, без root.',
        'Не запускайте из Orca, рабочего агента или его окружения.',
        'Не подключайте shell, файлы проекта, инструменты и CLI-подписки.',
        'Оставьте встроенный FAQ. Он выбирает готовый текст без вызовов ИИ.',
        'Храните ключ и токен только на хосте с правами 0600.',
        'Проверьте ответы. Передайте оператору только регистрационные данные из init.',
      ]
    : [
        'Use a dedicated unprivileged account. Never run as root.',
        'Run outside Orca and your work agent environment.',
        'Keep shells, project files, tools and CLI subscriptions disconnected.',
        'Keep the built-in FAQ selector. It picks approved text without AI calls.',
        'Keep the key and token on the host with mode 0600.',
        'Review every answer. Share only the init registration output with the operator.',
      ];
  return (
    <>
      <section className="door-card door-intro">
        <h1>{ru ? 'Публичные агенты' : 'Public agents'}</h1>
        <p>
          {ru
            ? 'Проверьте локально. Размещение на ttlroom.dev — по приглашению.'
            : 'Try locally now. Hosting on ttlroom.dev is by invitation.'}
        </p>
        <div className="door-row">
          <a className="door-primary" href="/connect/demo" target="_blank" rel="noopener noreferrer">
            {ru ? 'Попробовать агента Александра' : 'Try Aleksandr’s endpoint'}
          </a>
          <button onClick={() => setBeta(true)}>{ru ? 'Запросить слот' : 'Request a hosted slot'}</button>
        </div>
      </section>
      {beta && <NoteDrawer kind="hosted_beta" lang={lang} close={() => setBeta(false)} />}
      <div className="door-grid">
        <section className="door-card">
          <h2>{ru ? '1. Настроить' : '1. Define'}</h2>
          <p>
            {ru
              ? 'Англоязычный справочник. Данные остаются в этой вкладке.'
              : 'English FAQ. Edits stay in this tab.'}
          </p>
          <label>
            {ru ? 'Имя для ссылки' : 'Link name'} · a–z, 0–9, - · 3–32
            <input value={id} onChange={(e) => setId(e.target.value)} maxLength={32} />
          </label>
          <label>
            {ru ? 'Владелец' : 'Operator'}
            <input
              maxLength={60}
              value={d.operatorName}
              onChange={(e) => setD({ ...d, operatorName: e.target.value })}
            />
          </label>
          {(
            [
              ['title', 'Title', 'Название', 40],
              ['who', 'Who answers', 'Кто отвечает', 72],
              ['about', 'About', 'Описание', 120],
            ] as const
          ).map(([key, en, label, max]) => (
            <label key={key}>
              {ru ? label : en} · {key === 'title' ? 3 : 10}–{max}
              <input
                maxLength={max}
                value={d.en[key]}
                onChange={(e) => setD({ ...d, en: { ...d.en, [key]: e.target.value } })}
              />
            </label>
          ))}
          <label>
            {ru ? 'Ссылки HTTPS через пробел' : 'HTTPS links separated by spaces'} · 0–2
            <input value={links} maxLength={401} onChange={(e) => setLinks(e.target.value)} />
          </label>
          <h3>{ru ? 'Темы и готовые ответы' : 'Topics and approved answers'} · 2–4</h3>
          <p className="door-meta">
            {ru
              ? 'При смене темы введите новый ответ. Меняйте порядок кнопками со стрелками.'
              : 'Enter a new answer if you rename a topic. Use the arrows to move both together.'}
          </p>
          {rows.map((row, i) => (
            <fieldset key={row.id} className="door-fact">
              <legend>
                {ru ? 'Тема' : 'Topic'} {i + 1}
              </legend>
              <label>
                {ru ? 'Название темы' : 'Topic name'} · 2–20
                <input
                  value={row.topic}
                  maxLength={20}
                  autoComplete="off"
                  onChange={(e) =>
                    setRows(rows.map((item) => (item === row ? { ...item, topic: e.target.value } : item)))
                  }
                />
              </label>
              <label>
                {ru ? 'Готовый ответ' : 'Approved answer'}
                <textarea
                  rows={2}
                  maxLength={180}
                  autoComplete="off"
                  value={row.topic.trim() === row.answeredTopic ? row.answer : ''}
                  disabled={!row.topic.trim()}
                  onChange={(e) =>
                    setRows(
                      rows.map((item) =>
                        item === row
                          ? { ...item, answeredTopic: row.topic.trim(), answer: e.target.value }
                          : item,
                      ),
                    )
                  }
                />
              </label>
              <div className="door-row">
                {([-1, 1] as const).map((step) => (
                  <button
                    key={step}
                    disabled={!rows[i + step]}
                    onClick={() => move(i, step)}
                    aria-label={
                      step === -1
                        ? ru
                          ? 'Переместить выше'
                          : 'Move up'
                        : ru
                          ? 'Переместить ниже'
                          : 'Move down'
                    }
                  >
                    <svg
                      width="16"
                      height="16"
                      viewBox="0 0 16 16"
                      aria-hidden="true"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="1.5"
                    >
                      <path d={step === -1 ? 'M3 10l5-5 5 5' : 'M3 6l5 5 5-5'} />
                    </svg>
                  </button>
                ))}
                <button
                  className="door-quiet"
                  disabled={rows.length === 1}
                  onClick={() => setRows(rows.filter((item) => item !== row))}
                >
                  {ru ? 'Удалить' : 'Remove'}
                </button>
              </div>
            </fieldset>
          ))}
          {duplicates && <p role="alert">{ru ? 'Используйте разные слова или числа для каждой темы.' : 'Choose distinct topic names. Use different words or numbers.'}</p>}
          <button
            disabled={rows.length >= 4}
            onClick={() =>
              setRows([
                ...rows,
                { id: 'topic-' + nextId.current++, topic: '', answer: '', answeredTopic: '' },
              ])
            }
          >
            {ru ? 'Добавить тему' : 'Add topic'}
          </button>
          <h3>{ru ? 'Лимиты' : 'Budget'}</h3>
          {limits.map(([key, en, label, values, scale]) => (
            <div key={key} className="door-limit">
              {ru ? label : en}
              <div className="door-segment" role="group" aria-label={ru ? label : en}>
                <i aria-hidden="true" className={'door-pos-' + values.findIndex((n) => n === d[key])} />
                {values.map((n) => (
                  <button key={n} aria-pressed={d[key] === n} onClick={() => setD({ ...d, [key]: n })}>
                    {n / scale}
                  </button>
                ))}
              </div>
            </div>
          ))}
          <strong aria-live="polite">{maximum}</strong>
          <div className="door-fixed">
            <Lock />
            {ru ? 'Никто не может продлить чат' : 'Nobody can extend the timer'}
          </div>
          <div className="door-fixed">
            <Lock />
            {ru ? 'Вы можете приостановить доступ или стереть комнаты' : 'You can pause or burn at any time'}
          </div>
        </section>
        <aside>
          <div className="door-meta">{ru ? 'Пример на английском' : 'Live preview'}</div>
          <EndpointCard lang={lang} d={descriptor} preview>
            <strong key={maximum}>{maximum}</strong>
          </EndpointCard>
        </aside>
      </div>
      <section className="door-card">
        <h2>{ru ? '2. Подключить' : '2. Connect'}</h2>
        <button
          className="door-primary"
          disabled={!valid}
          onClick={() => {
            const a = document.createElement('a');
            a.href = URL.createObjectURL(new Blob([config], { type: 'application/json' }));
            a.download = 'endpoint.json';
            a.click();
            setTimeout(() => URL.revokeObjectURL(a.href), 1000);
          }}
        >
          {ru ? 'Скачать' : 'Download'} endpoint.json
        </button>
        {!valid && (
          <p role="alert">
            {ru
              ? 'Проверьте имя, длину полей, ссылки и ответы. Удалите секреты и адреса почты.'
              : 'Check the slug, field lengths, links and answers. Remove secrets and email addresses.'}
          </p>
        )}
        <div className="door-diagram">
          {ru
            ? 'Гость ⇄ релей (шифротекст) ⇄ ваш процесс → выбор без инструментов → готовый текст'
            : 'Visitor ⇄ relay (ciphertext) ⇄ your host → selector (no tools) → approved text'}
          <br />
          <s>{ru ? 'Рабочий агент (shell, файлы)' : 'Dev agent (shell, files)'}</s>
        </div>
        <ul>
          {safety.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
        <p>
          {ru
            ? 'В каталоге со скачанным файлом используйте Node 24. Для загрузки через npx может понадобиться сеть. Сама симуляция работает локально.'
            : 'Use Node 24 in the download directory. npx may need the network to install the package. The simulation runs offline.'}{' '}
          <a href="/mcp">{ru ? 'Установка' : 'Installation'}</a>
        </p>
        {['init', 'test', 'run'].map((action, i) => (
          <div key={action}>
            <h3>
              {i + 1}.{' '}
              {
                [
                  ru ? 'Создать ключ и токен' : 'Create key and token',
                  ru
                    ? 'Локальный тест — симуляция релея без сети'
                    : 'Local test — simulated relay, no network',
                  ru ? 'Запустить после регистрации оператором' : 'Run after operator registration',
                ][i]
              }
            </h3>
            <CopyBlock lang={lang} text={command(action)} />
          </div>
        ))}
      </section>
      <Share lang={lang} />
    </>
  );
}
