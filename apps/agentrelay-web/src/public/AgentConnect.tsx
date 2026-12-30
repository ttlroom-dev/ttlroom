import { useEffect, useRef, useState } from 'react';
import {
  doorPolicyHash,
  isValidDoorDescriptor,
  isValidDoorSlug,
  isValidDoorPublicKey,
  type DoorDescriptor,
} from '@ttlroom/crypto';
import {
  apiSettings, promptFits, minimumCallMicros, type ApiConfig,
  draftConfig,
  importFaqConfig,
  parseFaqDraft,
  renderFaqDraft,
  topicExpectations,
  validateFaqDraft,
  type DraftConfig,
} from '../../../../packages/ttlroom-mcp/src/faqDraft';
import { importedTopics, DEFAULT_RESPONDER_MODES, modeNames, providers, disclosure, durations, presets } from './presets';
import { ShareKit } from './ShareKit';
import { BotPreview } from './BotPreview';
import { draftingPrompt } from './botPrompts';
import type { Locale } from '../types';
import { CopyBlock, Lock, StatusStrip } from './EndpointCard';
import { NoteDrawer } from './NoteDrawer';
import {
  DoorError,
  endpointUrl,
  envelopeBytes,
  faq,
  renderFact,
  validFacts,
  publicSecret,
  readCard,
  type Card,
  type Fact,
} from './doorClient';

const limits = [
  ['ttlSeconds', 'Timer · min', 'Таймер · мин', [180, 300, 600], 60],
  ['pairs', 'Questions', 'Вопросы', [4, 6, 8], 1],
  ['maxEnvelopeBytes', 'Message size (kilobytes)', 'Размер сообщения (килобайты)', [1024, 2048], 1024],
  ['slots', 'Parallel chats', 'Параллельные чаты', [1, 2], 1],
  ['hourlyCap', 'Chats per hour', 'Чатов в час', [3, 6], 1],
  ['dailyCap', 'Chats per 24 h (rolling)', 'Чатов за последние 24 ч', [12, 24], 1],
] as const;
// Keep the approval with its topic. An unfinished rename can be undone
// without losing text, but the old answer cannot be exported for a new topic.
const starter = [
  { id: 'topic-1', topic: 'Setup', answer: '' },
  { id: 'topic-2', topic: 'API limits', answer: '' },
].map(({ id, topic, answer }) => ({
  id,
  topic,
  answer,
  answeredTopic: JSON.stringify([topic, '']),
  chip: true,
  importedLabel: '',
  importedRu: '',
  importedTrigger: '',
  aliases: '',
  topicRu: '',
  answerRu: '',
  approvedRu: '',
}));
type Row = (typeof starter)[number];
const blankRu = { title: '', who: '', about: '', topics: [] as string[] };
const clean = (text: string) => text.trim().normalize('NFC');
function approval(row: Row, bilingual: boolean) {
  return JSON.stringify([clean(row.topic), bilingual ? clean(row.topicRu) : '']);
}
function matches(facts: Fact[], id: string, label: string, ru: boolean) {
  const result = faq(facts, ru ? 'Расскажите о теме «' + label + '».' : 'Tell me about ' + label + '.');
  return result.intent === 'answer' && result.factIds[0] === id;
}
const defaults: DoorDescriptor = {
  ttlSeconds: 300,
  pairs: 4,
  maxEnvelopeBytes: 2048,
  slots: 2,
  hourlyCap: 6,
  dailyCap: 24,
  mode: DEFAULT_RESPONDER_MODES[0]!,
  provider: 'Ollama',
  operatorName: '',
  relayOperated: false,
  links: [],
  en: {
    title: '',
    who: '',
    about: 'Ask about setup and API limits.',
    topics: starter.map((row) => row.topic),
  },
  ru: null,
};
function Share({
  lang,
  expected,
  slug,
  valid,
  approved,
}: {
  lang: Locale;
  expected: DoorDescriptor;
  slug: string;
  valid: boolean;
  approved: boolean;
}) {
  // public-host up prints this public fragment. Never accept credentials or foreign origins.
  const [launch] = useState(() => /^#door=([a-z0-9-]{3,32})&pk=([\w-]{43})$/.exec(location.hash));
  const [existing, setExisting] = useState('');
  const [returning, setReturning] = useState(false);
  const [checked, setChecked] = useState('');
  const [matchedPolicy, setMatchedPolicy] = useState('');
  const [answered, setAnswered] = useState('');
  const ru = lang === 'ru';
  const [id, setId] = useState(launch?.[1] ?? '');
  const [pk, setPk] = useState(launch?.[2] ?? '');
  const [status, setStatus] = useState<Card | string>('');
  const validKey = isValidDoorSlug(id) && isValidDoorPublicKey(pk);
  const url = validKey ? endpointUrl(id, pk) : '';
  const [active, setActive] = useState<AbortController>();
  function clear() {
    active?.abort();
    setStatus('');
    setChecked('');
    setMatchedPolicy('');
    setAnswered('');
  }
  useEffect(() => {
    if (typeof status !== 'object') return;
    const timer = setTimeout(() => setStatus('stale'), 30000);
    return () => clearTimeout(timer);
  }, [status]);
  useEffect(() => () => active?.abort(), [active]);
  const policy = JSON.stringify([slug, expected]);
  const matching = matchedPolicy === policy;
  const verified = typeof status === 'object' && matching && valid;
  const sharedBefore = returning && existing === url && validKey;
  return (
    <section className="door-card">
      <h2>{ru ? 'Проверка живого бота' : 'Check the live bot'}</h2>
      <p>
        {ru
          ? 'Введите имя ссылки и открытый ключ из терминала. Никогда не вставляйте токен или закрытый ключ.'
          : 'Use the link name and public key printed by the setup command. Never paste a host token or private key.'}
      </p>
      <label>
        {ru ? 'Имя ссылки' : 'Link name'}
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
        {ru ? 'Открытый ключ' : 'Public key'}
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
      <label className="door-option">
        <input type="checkbox" checked={returning} onChange={(e) => setReturning(e.target.checked)} />
        {ru ? 'У меня уже есть опубликованная ссылка' : 'I already published this link'}
      </label>
      {returning && (
        <label>
          {ru ? 'Вставьте прежнюю ссылку с ключом' : 'Paste your existing pinned link'}
          <input
            autoComplete="off"
            value={existing}
            onChange={(e) => {
              const value = e.target.value.trim();
              setExisting(publicSecret(value) ? '' : value);
            }}
          />
        </label>
      )}
      <p>
        {ru ? 'Черновик' : 'Draft'}
        {valid && (ru ? ' → Проверен локально' : ' → Validated locally')}
        {verified && (ru ? ' → Зарегистрирован' : ' → Registered')}
        {verified && status.state === 'online' && (ru ? ' → В сети' : ' → Online')}
        {verified &&
          answered === policy &&
          (ru ? ' → Ответ подтверждён автором' : ' → Answered (author confirmed)')}
      </p>
      {validKey && typeof status !== 'object' && (
        <p>
          {ru
            ? 'Локальный черновик. Проверьте статус после регистрации.'
            : 'Local draft. Check status after registration.'}
        </p>
      )}
      {typeof status === 'object' && (
        <>
          {launch && !expected.operatorName && (
            <div role="status">
              {ru ? 'Откройте endpoint.json для проверки карточки.' : 'Open your endpoint.json to confirm the card.'}
              <button onClick={() => document.getElementById('studio-file')?.click()}>{ru ? 'Открыть файл' : 'Open file'}</button>
            </div>
          )}
          {!matching && (!launch || !!expected.operatorName) && (
            <p role="alert">{ru ? 'Карточка отличается от черновика.' : 'Card differs from this draft.'}</p>
          )}
          {verified && status.state === 'online' && (
            <label className="door-option">
              <input
                type="checkbox"
                checked={answered === policy}
                onChange={(e) => setAnswered(e.target.checked ? policy : '')}
              />
              {ru ? 'Ответ получен в живом чате' : 'I received a live reply'}
            </label>
          )}
          {sharedBefore && !(verified && approved && status.state === 'online') && (
            <CopyBlock lang={lang} text={url} />
          )}
          {verified && approved && status.state === 'online' && <ShareKit lang={lang} url={url} />}
        </>
      )}
      {status === 'stale' && (
        <p>{ru ? 'Статус устарел. Проверьте снова.' : 'Status expired. Check again.'}</p>
      )}
      {checked && <time>{checked}</time>}
      <div className="door-row">
        <button
          disabled={!validKey || status === 'pending'}
          onClick={async () => {
            const c = new AbortController();
            setActive(c);
            setStatus('pending');
            setAnswered('');
            try {
              const value = await readCard(id, pk, c.signal);
              const match =
                valid &&
                (!slug || slug === value.id) &&
                (await doorPolicyHash(expected)) === value.policyHash;
              if (!c.signal.aborted) {
                setMatchedPolicy(match ? policy : '');
                setStatus(value);
              }
            } catch (e) {
              if (!c.signal.aborted) setStatus(e instanceof DoorError ? e.code : 'error');
            } finally {
              if (!c.signal.aborted) setChecked(new Date().toLocaleTimeString(lang));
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
              'Не удалось подтвердить регистрацию'
            ) : (
              'Could not confirm registration'
            )
          ) : status === 'MISMATCH' ? (
            ru ? (
              'Ключ не совпадает'
            ) : (
              'Key mismatch'
            )
          ) : status && status !== 'stale' ? (
            ru ? (
              'Не удалось проверить'
            ) : (
              'Could not check'
            )
          ) : null}
        </div>
      </div>
    </section>
  );
}

export function AgentConnect({ lang }: { lang: Locale }) {
  const ru = lang === 'ru';
  const [beta, setBeta] = useState(false);
  const [id, setId] = useState('');
  const [edited, setEdited] = useState(false);
  const [d, setD] = useState(() => ru ? { ...defaults, en: { ...defaults.en, about: 'Вопросы о настройке и лимитах API.' } } : defaults);
  const [api, setApi] = useState<ApiConfig>({ ...providers.Ollama, provider: 'Ollama',
    systemPrompt: ru ? 'Отвечайте кратко по темам бота. Если данных нет, скажите об этом.' : 'Answer briefly about the stated topics. Say when information is missing.' });
  const cards = d.mode === 'faq' || (d.mode === 'api' && api.systemPrompt === undefined);
  const [links, setLinks] = useState('');
  const [rows, setRows] = useState(() => ru ? starter.map((row, i) => ({ ...row, topic: i ? 'Лимиты API' : 'Настройка' })) : starter);
  const nextId = useRef(starter.length + 1);
  function move(index: number, step: -1 | 1) {
    const next = [...rows];
    const destination = index + step;
    [next[index], next[destination]] = [next[destination]!, next[index]!];
    setRows(next);
  }
  const [bilingual, setBilingual] = useState(false);
  const [copyRu, setCopyRu] = useState(blankRu);
  const [importError, setImportError] = useState('');
  const [presetName, setPresetName] = useState('Guide');
  const [preserved, setPreserved] = useState('');
  const [legacyOrder, setLegacyOrder] = useState<string[]>();
  const [save, setSave] = useState(false);
  const [storageError, setStorageError] = useState<boolean | 'empty'>(false);
  const [reviewed, setReviewed] = useState('');
  const [reviewedRu, setReviewedRu] = useState('');
  function edit(row: Row, patch: Partial<Row>) {
    setRows(rows.map((item) => (item === row ? { ...item, ...patch } : item)));
  }
  function add(chip: boolean) {
    let key: string;
    do {
      key = 'topic-' + nextId.current++;
    } while (rows.some((row) => row.id === key));
    setRows([
      ...rows,
      {
        id: key,
        topic: '',
        answer: '',
        answeredTopic: '',
        chip,
        importedLabel: '',
        importedRu: '',
        importedTrigger: '',
        aliases: '',
        topicRu: '',
        answerRu: '',
        approvedRu: '',
      },
    ]);
  }
  const facts: Fact[] = rows.map((row) => {
    const key = approval(row, bilingual);
    return {
      id: row.id,
      q: [
        clean(row.topic) === row.importedLabel ? row.importedTrigger : clean(row.topic),
        ...(bilingual &&
        clean(row.topicRu) &&
        clean(row.topicRu) !== row.importedRu &&
        !row.aliases.split('\n').includes(clean(row.topicRu))
          ? [clean(row.topicRu)]
          : []),
        ...row.aliases.split('\n').map(clean).filter(Boolean),
      ],
      en: key === row.answeredTopic ? clean(row.answer) : '',
      ...(bilingual ? { ru: key === row.approvedRu ? clean(row.answerRu) : '' } : {}),
    };
  });
  const chips = rows.filter((row) => row.chip);
  const descriptor = {
    ...d,
    provider: d.provider.trim(),
    links: links.split(/\s+/).filter(Boolean),
    en: { ...d.en, topics: chips.map((row) => clean(row.topic)) },
    ru: bilingual ? { ...copyRu, topics: chips.map((row) => clean(row.topicRu)) } : null,
  };
  async function load(file: File) {
    try {
      if (file.size > 65536) throw Error('64 KiB');
      const text = await file.text();
      let data: DraftConfig;
      if (file.name.endsWith('.md')) {
        const draft = parseFaqDraft(text);
        const withRu = draft.titleRu || draft.cards.some((c) => c.chipRu || c.ru);
        const base = {
          ...descriptor, mode: 'faq' as const, provider: 'none',
          ru: withRu
            ? (descriptor.ru ?? {
                title: 'Справочник',
                who: 'Автоматический справочник',
                about: 'Выберите тему для вопроса.',
                topics: [],
              })
            : null,
        };
        const normalized = parseFaqDraft(renderFaqDraft(draft));
        data = draftConfig(normalized, { id, descriptor: base, facts: [] });
        // Markdown can omit identity fields. Validate the imported answers before asking for identity.
        validateFaqDraft({ ...data, descriptor: { ...data.descriptor,
          operatorName: data.descriptor.operatorName || 'Draft',
          en: { ...data.descriptor.en, title: data.descriptor.en.title || 'Draft', who: data.descriptor.en.who || 'Draft guide' } } });
      } else {
        let raw;
        try {
          raw = JSON.parse(text);
        } catch (error) {
          const position = /position (\d+)/.exec(String(error))?.[1];
          const offset = position ? Number(position) : text.length;
          throw Error('INVALID_JSON line ' + text.slice(0, offset).split('\n').length);
        }
        if (!isValidDoorDescriptor(raw.descriptor) || publicSecret(text)) throw Error('INVALID_CONFIG');
        // The shared importer normalizes relayOperated. Never pass an operator card through it.
        if (raw.descriptor.relayOperated || !DEFAULT_RESPONDER_MODES.includes(raw.descriptor.mode)) {
          setPreserved(text);
          setImportError('');
          return;
        }
        if (raw.descriptor.mode === 'faq') data = importFaqConfig(text);
        else {
          if (raw.id === undefined) raw.id = '';
          if (typeof raw.id !== 'string' || (raw.id !== '' && !isValidDoorSlug(raw.id))) throw Error('INVALID_CONFIG');
          if (!Array.isArray(raw.facts) || raw.facts.length > 60 || (raw.facts.length && !validFacts(raw.facts, raw.descriptor)) ||
              (raw.descriptor.mode === 'custom' && raw.api !== undefined)) throw Error('INVALID_CONFIG');
          if (raw.descriptor.mode === 'api') raw.api = apiSettings(raw.api, raw.descriptor.provider);
          data = raw;
        }
      }
      const desc = data.descriptor;
      const free = desc.mode === 'custom' || (desc.mode === 'api' && !!(data as { api?: ApiConfig }).api?.systemPrompt);
      const ids = free ? importedTopics(desc.en.topics, data.facts)
        : topicExpectations(data);
      const imported = data.facts.map((fact) => {
        const index = ids.indexOf(fact.id);
        const topic = desc.en.topics[index] ?? fact.q[0]!;
        const topicRu = desc.ru?.topics[index] ?? '';
        const row = {
          id: fact.id,
          topic,
          topicRu,
          chip: index >= 0,
          importedLabel: topic,
          importedRu: topicRu,
          importedTrigger: fact.q[0]!,
          aliases: fact.q.slice(1).join('\n'),
          answer: fact.en,
          answerRu: fact.ru ?? '',
          answeredTopic: '',
          approvedRu: '',
        };
        row.answeredTopic = row.approvedRu = approval(row, !!desc.ru);
        return row;
      });
      if (free) {
        ids.forEach((id, i) => {
          if (!imported.some(row => row.id === id)) imported.push({ ...starter[0]!, id, topic: desc.en.topics[i]!,
            topicRu: desc.ru?.topics[i] ?? '', chip: true, answeredTopic: '' });
        });
        imported.sort((a, b) => (a.chip ? ids.indexOf(a.id) : 100) - (b.chip ? ids.indexOf(b.id) : 100));
      }
      if (
        imported.filter(row => row.chip).length !== ids.length ||
        imported.filter((row) => row.chip).some((row, i) => row.id !== ids[i]) ||
        data.facts.some(
          (f) =>
            (!desc.ru && f.ru) ||
            f.en !== clean(f.en) ||
            (f.ru && f.ru !== clean(f.ru)) ||
            f.q.some((q) => q !== clean(q)),
        )
      ) {
        setPreserved(text);
        return;
      }
      setPreserved('');
      setPresetName('');
      setLegacyOrder(data.topicIds ? undefined : ids);
      setReviewed('');
      setReviewedRu('');
      setRows(imported);
      if (desc.mode === 'api') setApi((data as DraftConfig & { api: ApiConfig }).api);
      setD(desc);
      setId(data.id);
      setLinks(desc.links.join(' '));
      setBilingual(!!desc.ru);
      setCopyRu(desc.ru ?? blankRu);
      setImportError('');
    } catch (error) {
      const reason = error instanceof Error ? error.message : '';
      const line = /line (\d+)/.exec(reason)?.[1];
      setImportError(
        line
          ? (ru ? 'Строка ' : 'Line ') + line
          : reason === '64 KiB'
            ? ru ? 'Файл больше 64 килобайт' : 'File exceeds 64 kilobytes'
            : reason === 'SIMULATION_FAQ_MISMATCH'
              ? ru
                ? 'Неоднозначная тема или неверный ID'
                : 'Ambiguous topic or incorrect ID'
              : ru ? 'Проверьте формат файла и поля карточки.' : 'Check the file format and card fields.',
      );
    }
  }
  const count = d.dailyCap * d.pairs;
  const maximum = ru
    ? `Максимум ${count} ${new Intl.PluralRules('ru').select(count) === 'few' ? 'ответа' : 'ответов'} в сутки`
    : `At most ${count} answers per day`;
  const mismatchedTopics = chips.some(
    (row) =>
      !matches(facts, row.id, clean(row.topic), false) ||
      (bilingual && !matches(facts, row.id, clean(row.topicRu), true)),
  );
  const ids = chips.map((row) => row.id);
  const retainLegacy = legacyOrder && ids.join() === legacyOrder.join();
  const notes = cards ? facts : facts.filter((_, i) => rows[i]!.answer.trim() || (bilingual && rows[i]!.answerRu.trim()));
  const draft = { id, descriptor, facts: notes, ...(cards && !retainLegacy ? { topicIds: ids } : {}),
    ...(d.mode === 'api' ? { api } : {}) };
  const config = JSON.stringify(draft);
  const usable = ((!cards && !notes.length) || validFacts(notes, descriptor)) && !publicSecret(config);
  const missing = rows.find(row => !clean(row.answer) || (bilingual && !clean(row.answerRu)));
  const apiLimits = ([['dailyRequests', 'Requests per day', 'Запросов в сутки'], ['inputMicrosPerMillion', 'Input per million tokens', 'Ввод за миллион токенов'],
              ['outputMicrosPerMillion', 'Output per million tokens', 'Вывод за миллион токенов'], ['maxCallMicros', 'Per request', 'На запрос'],
              ['dailyMicros', 'Daily spend', 'Расход за день'], ['monthlyMicros', 'Monthly spend', 'Расход за месяц']] as const);
  const local = api.provider === 'Ollama';
  const dollars = new Intl.NumberFormat(ru ? 'ru-RU' : 'en-US', {
    style: 'currency', currency: 'USD', maximumFractionDigits: 6,
  });
  let apiProblem = '';
  if (d.mode === 'api') {
    const invalid = apiLimits.find(([key]) => (key === 'dailyRequests' || !local) &&
      (!Number.isSafeInteger(api[key]) || (api[key] ?? 0) <= 0));
    if (invalid) apiProblem = (ru ? invalid[2] + ' — укажите целое число от 1.' : invalid[1] + ' must be a positive integer.');
    else if (local && /(?:^|[:-])cloud$/i.test(api.model)) apiProblem = ru ? 'Выберите локальную модель без суффикса cloud.' : 'Choose a local model without the cloud suffix.';
    else if (!local && api.maxCallMicros < minimumCallMicros(api)) apiProblem =
      (ru ? 'На запрос нужно не менее ' : 'Per request must be at least ') + minimumCallMicros(api) + ' µ$.';
    else if (api.maxCallMicros > api.dailyMicros) apiProblem = ru ? 'Расход за день должен покрывать один запрос.' : 'Daily spend must cover one request.';
    else if (api.dailyMicros > api.monthlyMicros) apiProblem = ru ? 'Расход за месяц должен покрывать дневной лимит.' : 'Monthly spend must cover daily spend.';
    else {
      try {
        apiSettings(api, descriptor.provider);
        if (!promptFits(api, notes, descriptor)) apiProblem = ru
          ? 'Сократите роль, карточку или заметки. Лимит запроса — 16 КиБ в UTF-8.'
          : 'Shorten the role, public card or notes to fit the 16 KiB UTF-8 prompt limit.';
      } catch (error) {
        if (error instanceof Error && error.message === 'INVALID_TARIFF')
          apiProblem = ru ? 'Проверьте название модели (до 80 знаков, без /).' : 'Check the model name (up to 80 characters, no /).';
        else if (api.systemPrompt && ([...api.systemPrompt.trim()].length < 10 || /[\p{Cc}\p{Cs}\p{Bidi_Control}]/u.test(api.systemPrompt)))
          apiProblem = ru ? 'Укажите роль от 10 до 4000 знаков без управляющих символов.' : 'Use 10–4000 characters without controls for the role.';
        else apiProblem = ru ? 'Проверьте локальный адрес, например http://127.0.0.1:11434.' : 'Check the loopback address, e.g. http://127.0.0.1:11434.';
      }
    }
  }
  const incompleteNote = !cards && rows.find((row, i) =>
    (row.answer.trim() || (bilingual && row.answerRu.trim())) &&
    (!facts[i]!.en || (bilingual && !facts[i]!.ru)));
  const problem = !clean(d.operatorName) || /^example studio$/i.test(clean(d.operatorName))
    ? ru ? 'Укажите настоящего оператора.' : 'Enter the actual operator name.'
    : clean(d.en.title).length < 3 ? ru ? 'Введите название от 3 знаков.' : 'Enter a title of at least 3 characters.'
    : clean(d.en.who).length < 10 ? ru ? 'Опишите, кто отвечает (от 10 знаков).' : 'Describe who answers in at least 10 characters.'
    : clean(d.en.about).length < 10 ? ru ? 'Введите описание от 10 знаков.' : 'Enter a description of at least 10 characters.'
    : id && !isValidDoorSlug(id) ? ru ? 'Исправьте имя ссылки.' : 'Check the link name.'
    : descriptor.links.some(link => !link.startsWith('https://')) ? ru ? 'Укажите HTTPS-ссылку.' : 'Use an HTTPS link.'
    : publicSecret(config) ? ru ? 'Удалите секреты и адреса почты.' : 'Remove secrets and email addresses.'
    : apiProblem ? apiProblem
    : d.mode === 'custom' && !d.provider.trim() ? ru ? 'Укажите название скрипта.' : 'Enter a script label.'
    : cards && missing ? (ru ? 'Добавьте ответ по теме «' + missing.topic + '».' : 'Write an answer for ' + missing.topic)
    : cards && rows.some(row => approval(row, bilingual) !== row.answeredTopic || (bilingual && approval(row, bilingual) !== row.approvedRu))
      ? ru ? 'Подтвердите ответы после изменения темы.' : 'Reapprove answers after changing a topic.'
    : incompleteNote ? ru
      ? `Заполните и подтвердите заметку по теме «${incompleteNote.topic}» или очистите её.`
      : `Complete and reapprove the note for ${incompleteNote.topic}, or clear it.`
    : '';
  let valid = !problem && usable && new TextEncoder().encode(config).length <= 65536;
  if (valid) {
    try {
      if (!isValidDoorDescriptor(descriptor)) throw Error();
      if (cards) validateFaqDraft({ ...draft, descriptor: { ...descriptor, mode: 'faq', provider: 'none' } });
    } catch {
      valid = false;
    }
  }
  const approvedExport = !preserved && valid && reviewed === config && (!bilingual || reviewedRu === config);
  // Keep unfinished answers too. The launch config deliberately omits answers awaiting review.
  const snapshot = JSON.stringify({ id, d, api, links, rows, bilingual, copyRu, legacyOrder, presetName });
  useEffect(() => {
    if (!save) return;
    try {
      if (publicSecret(snapshot) || new TextEncoder().encode(config).length > 65536) {
        setStorageError(true);
        return;
      }
      sessionStorage.setItem('ttlroom:studio', snapshot);
      setStorageError(false);
    } catch {
      setStorageError(true);
    }
  }, [save, snapshot, config]);
  function restore() {
    try {
      const text = sessionStorage.getItem('ttlroom:studio');
      if (text === null) return setStorageError('empty');
      if (!text || publicSecret(text)) throw Error();
      const saved = JSON.parse(text);
      const textFields = (copy: Record<string, unknown>) =>
        ['title', 'who', 'about'].every((key) => typeof copy[key] === 'string');
      if (
        !textFields(saved.d.en) ||
        !textFields(saved.copyRu) ||
        !isValidDoorDescriptor({
          ...saved.d,
          // Unfinished display fields are checked separately and never exported here.
          en: { ...defaults.en, title: 'Draft', who: 'Draft guide' },
          ru: null,
          operatorName: 'Draft',
        }) ||
        saved.d.relayOperated ||
        (saved.d.mode === 'api' && !saved.api) ||
        typeof saved.d.operatorName !== 'string' ||
        typeof saved.id !== 'string' ||
        typeof saved.links !== 'string' ||
        typeof saved.bilingual !== 'boolean' ||
        typeof saved.presetName !== 'string' ||
        (saved.legacyOrder && !Array.isArray(saved.legacyOrder)) ||
        !Array.isArray(saved.rows) ||
        saved.rows.length < 2 ||
        saved.rows.length > 60 ||
        saved.rows.some((row: Row) =>
          Object.keys(starter[0]!).some(
            (key) => typeof row[key as keyof Row] !== typeof starter[0]![key as keyof Row],
          ),
        )
      )
        throw Error();
      setId(saved.id);
      if (saved.api) setApi(apiSettings(saved.api, saved.api.provider));
      setD(saved.d);
      setLinks(saved.links);
      setRows(saved.rows);
      setBilingual(saved.bilingual);
      setCopyRu(saved.copyRu);
      setLegacyOrder(saved.legacyOrder);
      setPresetName(saved.presetName);
      setReviewed('');
      setReviewedRu('');
      setImportError('');
      setPreserved('');
      setStorageError(false);
      setSave(true);
    } catch {
      setStorageError(true);
    }
  }
  const paid = d.mode === 'api' && api.provider !== 'Ollama';
  const launch = 'ttlroom-mcp public-host up --config ./endpoint.json' +
    (d.mode === 'custom' ? ' --selector exec:/abs/path/to/responder' : paid ? ' --register-only' : '');
  const safety = ru
    ? [
        'Отдельный непривилегированный пользователь, без root.',
        'Не запускайте из Orca, рабочего агента или его окружения.',
        'Не подключайте shell, файлы проекта, инструменты и CLI-подписки.',
        'Оставьте встроенный FAQ. Он выбирает готовый текст без вызовов ИИ.',
        'Храните ключ и токен только на хосте с правами 0600.',
        'Вводите код приглашения только в доверенном терминале.',
      ]
    : [
        'Use a dedicated unprivileged account. Never run as root.',
        'Run outside Orca and your work agent environment.',
        'Keep shells, project files, tools and CLI subscriptions disconnected.',
        'Keep the built-in FAQ selector. It picks approved text without AI calls.',
        'Keep the key and token on the host with mode 0600.',
        'Enter your invite code only in a trusted terminal.',
      ];
  return (
    <>
      <section className="door-card door-intro">
        <h1>{ru ? 'Публичные боты' : 'Public bots'}</h1>
        <p>
          {ru
            ? 'Проверьте локально. Запустите бота у себя по приглашению ttlroom.dev.'
            : 'Try locally now. Run the bot yourself with a ttlroom.dev invite.'}
        </p>
        <div className="door-row">
          <a className="door-primary" href="/connect/demo" target="_blank" rel="noopener noreferrer">
            {ru ? 'Попробовать агента Александра' : 'Try Aleksandr’s bot'}
          </a>
          <button onClick={() => setBeta(true)}>{ru ? 'Запросить приглашение' : 'Request an invite'}</button>
        </div>
      </section>
      {beta && <NoteDrawer kind="hosted_beta" lang={lang} close={() => setBeta(false)} />}
      <div className="door-grid">
        <section className="door-card" onChange={() => setEdited(true)} onClick={() => setEdited(true)}>
          <h2>{ru ? '1. Создать' : '1. Create'}</h2>
          <p>{ru ? 'Правки остаются в этой вкладке.' : 'Edits stay in this tab.'}</p>
          <div className="door-row">
            {DEFAULT_RESPONDER_MODES.map(mode => <button key={mode} aria-pressed={d.mode === mode}
              onClick={() => setD({ ...d, mode, provider: mode === 'faq' ? 'none' : mode === 'api' ? api.provider : '' })}>
              {modeNames[mode][ru ? 1 : 0]}
            </button>)}
          </div>
          {d.mode === 'api' && <>
            <strong>{ru ? 'Рекомендуем · без доступа к вашим файлам и чатам' : 'Recommended · no access to your files or chats'}</strong>
            <div className="door-row">{(Object.keys(providers) as ApiConfig['provider'][]).map(provider =>
              <button key={provider} aria-pressed={api.provider === provider} onClick={() => {
                setApi({ ...providers[provider], provider, systemPrompt: api.systemPrompt });
                setD({ ...d, provider });
              }}>{provider === 'Ollama' ? (ru ? 'Ollama (локально, $0)' : 'Ollama (local, $0)') : provider}</button>)}</div>
            <label>{ru ? 'Модель' : 'Model'}<input value={api.model} onChange={e => setApi({ ...api, model: e.target.value })} /></label>
            {api.provider === 'Ollama' && <label>{ru ? 'Локальный адрес' : 'Loopback address'}
              <input value={api.baseUrl} onChange={e => setApi({ ...api, baseUrl: e.target.value.replace(/^http:\/\/localhost(?=[:/]|$)/i, 'http://127.0.0.1') })} /></label>}
            {local && <p>{ru
              ? 'Используйте локальную модель на этом компьютере. Модели *-cloud отправляют сообщения на ollama.com. Адрес — 127.0.0.1.'
              : 'Use a model that runs on this machine. *-cloud models send messages to ollama.com. Use 127.0.0.1.'}</p>}
            <label>{ru ? 'Роль и контекст' : 'Role and context'}
              <textarea maxLength={4000} value={api.systemPrompt ?? ''} onChange={e => setApi({ ...api, systemPrompt: e.target.value.replace(/[\r\n]+/g, ' ').normalize('NFC') || undefined })} />
            </label>
            <p>{ru ? '10–4000 знаков в одну строку. Без роли модель только выбирает готовые ответы.' : '10–4000 characters on one line. With no role, AI only selects approved cards.'}</p>
            {api.provider !== 'Ollama' && <p>{ru ? 'Сверьте примерные тарифы. 1 000 000 микро-долларов = $1.' : 'Verify example rates. 1,000,000 microdollars = $1.'}</p>}
            {apiLimits
              .map(([key, en, label]) => (key === 'dailyRequests' || api.provider !== 'Ollama') && <label key={key}>{ru ? label : en}
                {key !== 'dailyRequests' && ' · µ$' + (api[key] == null ? '' : ' (= ' + dollars.format(api[key] / 1000000) + ')')}
                <input type="number" min={1} value={api[key] ?? ''} onChange={e => setApi({ ...api, [key]: e.target.value === '' ? undefined : Number(e.target.value) })} /></label>)}
          </>}
          {d.mode === 'custom' && <>
            <label>{ru ? 'Название скрипта' : 'Script label'}<input maxLength={40} value={d.provider} onBlur={() => setD({ ...d, provider: d.provider.trim() })} onChange={e => setD({ ...d, provider: e.target.value.trimStart() })} /></label>
            <p>{ru ? 'Сообщения могут содержать вредные инструкции. Запускайте отдельную обёртку в песочнице без доступа к файлам и чатам.' :
              'Visitor messages can contain prompt injection. Sandbox a dedicated wrapper without access to files or chats.'}</p>
          </>}
          {d.mode === 'faq' && <>
          <p>
            {ru
              ? 'Мгновенный FAQ · $0 за вызовы ИИ. Напишите два ответа.'
              : 'Instant FAQ · $0 in AI calls. Write two answers.'}
          </p>
          <div className="door-row">
            {presets.map((preset) => (
              <button
                key={preset.en}
                aria-pressed={presetName === preset.en}
                disabled={rows.some((row) => row.answer || row.answerRu)}
                onClick={() => {
                  const copy = ru ? preset.localized : preset;
                  setPresetName(preset.en);
                  setRows(starter.map((row, i) => ({ ...row, topic: copy.topics[i]! })));
                  setD({ ...d, en: { ...d.en, who: copy.who, about: copy.about } });
                }}
              >
                {ru ? preset.ru : preset.en}
              </button>
            ))}
          </div>
          {presetName === 'AI Twin Lite' && (
            <p>
              {ru
                ? 'Это автоматический бот. Он рассказывает о человеке от третьего лица.'
                : 'This automated bot describes the person in the third person. It never speaks on their behalf.'}
            </p>
          )}
          <details>
            <summary>{ru ? 'Подготовить с ИИ' : 'Draft with AI'}</summary>
            <CopyBlock lang={lang} text={draftingPrompt(lang)} />
          </details></>}
          <label className="door-option">
            <input
              type="checkbox"
              checked={save}
              onChange={(e) => {
                setSave(e.target.checked);
                if (!e.target.checked)
                  try {
                    sessionStorage.removeItem('ttlroom:studio');
                  } catch {
                    setStorageError(true);
                  }
              }}
            />
            {ru ? 'Сохранять черновик в этой вкладке' : 'Save draft in this tab'}
          </label>
          <button onClick={restore}>{ru ? 'Восстановить из вкладки' : 'Restore from tab'}</button>
          {storageError === 'empty' ? (
            <p role="status">{ru ? 'В этой вкладке нет сохранённого черновика.' : 'No saved draft in this tab.'}</p>
          ) : storageError && (
            <p role="alert">
              {ru
                ? 'Не удалось сохранить или открыть черновик. Проверьте размер и удалите секреты.'
                : 'Could not save or restore. Check the size and remove secrets.'}
            </p>
          )}
          {preserved && (
            <p role="status">
              {ru
                ? 'Только чтение. Исходный файл сохранён без изменений.'
                : 'Read only. Original file preserved unchanged.'}{' '}
              {JSON.parse(preserved).descriptor.relayOperated && (ru ? 'Этим ботом управляет релей.' : 'The relay operates this bot.')}
              <button onClick={() => setPreserved('')}>
                {ru ? 'Вернуться к черновику' : 'Return to draft'}
              </button>
              <a
                download="endpoint.json"
                href={'data:application/json;charset=utf-8,' + encodeURIComponent(preserved)}
              >
                {ru ? 'Скачать оригинал' : 'Download original'}
              </a>
            </p>
          )}
          <label>
            {ru ? 'Открыть файл студии' : 'Open studio file'} · JSON / Markdown · {ru ? 'до 64 килобайт' : 'up to 64 kilobytes'}
            <input
              id="studio-file" type="file"
              accept=".json,.md"
              style={{ minWidth: 0, maxWidth: '100%' }}
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void load(file);
                e.target.value = '';
              }}
            />
          </label>
          {importError && (
            <p role="alert">
              {importError} ·{' '}
              {ru
                ? 'Формат не поддерживается. Черновик не изменён.'
                : 'Unsupported studio file. Draft unchanged.'}
            </p>
          )}
          <button aria-pressed={bilingual} onClick={() => setBilingual(!bilingual)}>
            {bilingual ? (ru ? 'Оставить только EN' : 'Use EN only') : ru ? 'Добавить RU' : 'Add RU'}
          </button>
          <label>
            {ru ? 'Имя ссылки' : 'Link name'} · a–z, 0–9, - · 3–32 ·{' '}
            {ru ? 'оставьте пустым для автоматического назначения' : 'Assigned by up if blank'}
            <input value={id} onChange={(e) => setId(e.target.value)} maxLength={32} />
          </label>
          <label>
            {ru ? 'Оператор' : 'Operator'}
            <input
              maxLength={60}
              placeholder={ru ? 'Имя или организация' : 'Name or organization'}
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
            <div key={key}>
              <label>
                {ru ? label : en} · {key === 'title' ? 3 : 10}–{max}
                <input
                  maxLength={max}
                  placeholder={key === 'title' ? (ru ? 'Справочник' : 'Help desk') : (ru ? 'Автоматический справочник' : 'Automated guide')}
                  value={d.en[key]}
                  onChange={(e) => setD({ ...d, en: { ...d.en, [key]: e.target.value } })}
                />
              </label>
              {bilingual && (
                <label>
                  {ru ? label : en} · RU
                  <input
                    maxLength={max}
                    value={copyRu[key]}
                    onChange={(e) => setCopyRu({ ...copyRu, [key]: e.target.value })}
                  />
                </label>
              )}
            </div>
          ))}
          <label>
            {ru ? 'Ссылки HTTPS через пробел' : 'HTTPS links separated by spaces'} · 0–2
            <input value={links} maxLength={401} onChange={(e) => setLinks(e.target.value)} />
          </label>
          <h3>
            {!cards ? (ru ? 'Необязательные публичные заметки' : 'Optional public notes') : ru ? 'Карточки' : 'Fact cards'} · {rows.length}/60
          </h3>
          <p>
            {!cards ? (ru
              ? 'Темы показаны на карточке как кнопки (2–4). Заметки необязательны. После смены названия темы подтвердите заметку заново.'
              : 'Topics appear as chips on the card (2–4). Notes are optional. Reapprove a note after renaming its topic.')
              : ru ? 'Выберите 2–4 темы. После смены названия заново подтвердите ответы.'
              : 'Select 2–4 topics. Reapprove answers after renaming a topic.'}{' '}
            ({chips.length}/4)
          </p>
          {rows.map((row, i) => (
            <fieldset key={row.id} className="door-fact" style={{ minWidth: 0 }}>
              <legend>{row.id}</legend>
              <button
                aria-pressed={row.chip}
                disabled={!row.chip && chips.length >= 4}
                onClick={() => edit(row, { chip: !row.chip })}
              >
                {row.chip ? (ru ? '✓ В темах' : '✓ In topics') : ru ? 'Показать в темах' : 'Show in topics'}
              </button>
              {(bilingual ? (['en', 'ru'] as const) : (['en'] as const)).map((locale) => {
                const second = locale === 'ru';
                const approved = approval(row, bilingual);
                const answer = second ? row.answerRu : row.answer;
                const needsApproval = (second ? row.approvedRu : row.answeredTopic) !== approved;
                const size = envelopeBytes(renderFact(clean(answer), row.id));
                return (
                  <div key={locale}>
                    {/^(contact|связь|контакты)$/i.test(row.topic) && <p>{ru ? 'Укажите HTTPS-ссылку вместо адреса почты.' : 'Use an HTTPS link, not an email address.'}</p>}
                    <label>
                      {ru ? 'Название темы' : 'Topic name'} · {locale.toUpperCase()} {row.chip && ' · 2–20'}
                      <input
                        value={second ? row.topicRu : row.topic}
                        autoComplete="off"
                        onChange={(e) =>
                          edit(row, second ? { topicRu: e.target.value } : { topic: e.target.value })
                        }
                      />
                    </label>
                    <label>
                      {cards ? (ru ? 'Готовый ответ' : 'Approved answer') : (ru ? 'Публичная заметка' : 'Public note')} · {locale.toUpperCase()}
                      <textarea
                        rows={2}
                        autoComplete="off"
                        value={answer}
                        disabled={!clean(row.topic)}
                        onChange={(e) =>
                          edit(
                            row,
                            second
                              ? { approvedRu: approved, answerRu: e.target.value }
                              : { answeredTopic: approved, answer: e.target.value },
                          )
                        }
                      />
                    </label>
                    {needsApproval && answer && (
                      <button
                        onClick={() =>
                          edit(row, second ? { approvedRu: approved } : { answeredTopic: approved })
                        }
                      >
                        {ru ? 'Подтвердить' : 'Reapprove'}
                      </button>
                    )}
                    <output aria-invalid={size > d.maxEnvelopeBytes || [...answer].length > 420}>
                      {420 - [...answer].length} {ru ? 'знаков осталось' : 'characters left'}
                      {size > d.maxEnvelopeBytes && (ru ? ' · Сократите ответ' : ' · Shorten this answer')}
                    </output>
                  </div>
                );
              })}
              <label>
                {ru ? 'Другие вопросы · по одному на строку' : 'Aliases · one per line'}
                <textarea
                  rows={2}
                  value={row.aliases}
                  onChange={(e) => edit(row, { aliases: e.target.value })}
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
                  disabled={rows.length <= 2}
                  onClick={() => setRows(rows.filter((item) => item !== row))}
                >
                  {ru ? 'Удалить' : 'Remove'}
                </button>
              </div>
            </fieldset>
          ))}
          {cards && edited && mismatchedTopics && (
            <p role="alert">
              {ru
                ? 'Используйте разные слова или числа для каждой темы.'
                : 'Choose distinct topic names. Use different words or numbers.'}
            </p>
          )}
          <div className="door-row">
            <button disabled={chips.length >= 4 || rows.length >= 60} onClick={() => add(true)}>
              {ru ? 'Добавить тему' : 'Add topic'}
            </button>
            <button disabled={rows.length >= 60} onClick={() => add(false)}>
              {cards ? (ru ? 'Добавить карточку' : 'Add card') : (ru ? 'Добавить заметку' : 'Add note')}
            </button>
          </div>
          <h3>{ru ? 'Лимиты' : 'Budget'}</h3>
          <div className="door-row">
            {durations.map(([en, label, ttlSeconds, pairs]) => (
              <button
                key={en}
                aria-pressed={d.ttlSeconds === ttlSeconds && d.pairs === pairs}
                onClick={() => setD({ ...d, ttlSeconds, pairs })}
              >
                {ru ? label : en} · {ttlSeconds / 60} {ru ? 'мин' : 'min'} · {pairs} {ru ? pairs === 4 ? 'вопроса' : 'вопросов' : 'questions'}
              </button>
            ))}
          </div>
          <p>
            {ru
              ? 'Лимиты на бота за скользящие 24 часа. Живая проверка занимает один слот и расходует один чат.'
              : 'Limits apply per bot over a rolling 24 hours. Your live check uses one slot and one chat.'}
          </p>
          <details><summary>{ru ? 'Свои настройки' : 'Custom'}</summary>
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
          </details>
          <strong aria-live="polite">{maximum}</strong>
          <div className="door-fixed">
            <Lock />
            {ru ? 'Никто не может продлить чат' : 'Nobody can extend the timer'}
          </div>
          <div className="door-fixed">
            <Lock />
            {ru ? 'Приостановить доступ или сжечь комнаты — ttlroom-mcp public-host pause|burn --dir' : 'Pause or burn with ttlroom-mcp public-host pause|burn --dir'}
          </div>
        </section>
        <BotPreview lang={lang} descriptor={descriptor} facts={facts} cards={cards} usable={usable} />
      </div>
      <section className="door-card">
        <h2>{ru ? '3. Запустить и поделиться' : '3. Launch and share'}</h2>
        {(bilingual ? ['EN', 'RU'] : ['EN']).map((code) => (
          <label className="door-option" key={code}>
            <input
              type="checkbox"
              disabled={!valid}
              checked={(code === 'EN' ? reviewed : reviewedRu) === config}
              onChange={(e) => (code === 'EN' ? setReviewed : setReviewedRu)(e.target.checked ? config : '')}
            />
            {cards ? (ru ? 'Ответы проверены' : 'I reviewed the answers') : (ru ? 'Настройки и заметки проверены' : 'I reviewed the settings and notes')} · {code}
          </label>
        ))}
        <button
          className="door-primary"
          disabled={!approvedExport}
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
        {edited && !valid && (
          <p role="alert">
            {problem || (ru ? 'Проверьте выделенные поля карточки.' : 'Check the highlighted card fields.')}
          </p>
        )}
        <div className="door-diagram">
          {d.mode !== 'faq' ? disclosure(d, ru) : ru
            ? 'Гость ⇄ релей (шифротекст) ⇄ ваш процесс → выбор без инструментов → готовый текст'
            : 'Visitor ⇄ relay (ciphertext) ⇄ your host → selector (no tools) → approved text'}
          <br />
          <s>{ru ? 'Рабочий агент (shell, файлы)' : 'Dev agent (shell, files)'}</s>
        </div>
        <ul>
          {d.mode !== 'faq' && <li>{d.mode === 'custom' ? (ru ? 'Укажите путь к изолированной обёртке.' : 'Supply the absolute path to your sandboxed wrapper.')
            : api.provider === 'Ollama' ? (ru ? 'Запустите Ollama только на локальном адресе.' : 'Run Ollama on loopback only.')
            : (ru ? 'Задайте лимит у провайдера. В каталоге хоста создайте provider.key (0600). Затем установите TTLROOM_PROVIDER_HARD_CAP_CONFIRMED=1.'
              : 'Set a provider hard cap. Create provider.key (0600) in the host directory, then export TTLROOM_PROVIDER_HARD_CAP_CONFIRMED=1.')}</li>}
          {safety.filter((_, i) => i !== 3 || d.mode === 'faq').map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
        <p>
          {ru
            ? 'Укажите путь к файлу. Сохраните назначенное имя, ссылку возврата в Studio и путь --dir из терминала. При правках и переименовании повторите команду с тем же --dir.'
            : 'Choose the file path. Save the assigned name, Studio return link and printed --dir. For edits or a rename, repeat with that same --dir.'}{' '}
          {d.mode !== 'faq' && (ru
            ? 'Перед повтором команды остановите запущенный хост. Затем запустите его снова. '
            : 'Stop the running host before you repeat the command. Start it again after. ')}
          <a href="/mcp">{ru ? 'Установка' : 'Installation'}</a>
        </p>
        {d.mode === 'api' && local && !apiProblem && <>
          <p>{ru ? 'Установите Ollama. Запустите ollama serve и проверьте модель в другом терминале.' :
            'Install Ollama. Start ollama serve and check the model in another terminal.'}</p>
          <CopyBlock lang={lang} text={'ollama pull ' + api.model + '\nollama list'} />
        </>}
        <CopyBlock lang={lang} text={launch} />
        {paid && <>
          <p>{ru ? 'После регистрации задайте DIR из вывода команды и KEY с ключом провайдера. Сначала проверьте жёсткий лимит у провайдера.' :
            'After registration, set DIR to the printed directory and KEY to your provider key. Verify the provider hard cap first.'}</p>
          <CopyBlock lang={lang} text={'umask 077; printf %s "${KEY:?}" > "${DIR:?}/provider.key" &&\nTTLROOM_PROVIDER_HARD_CAP_CONFIRMED=1 ttlroom-mcp public-host run --dir "$DIR"'} />
        </>}
        <p>
          {ru
            ? 'Для изменения ответов добавьте --base-facts-sha256 со старым factsSha256. Сверьте ключ в выводе up. Если открыли новую вкладку, импортируйте свой JSON для сверки.'
            : 'For answer edits add --base-facts-sha256 with the previous factsSha256. Verify the key printed by up. In a new tab, restore your JSON to compare the card.'}
        </p>
      </section>
      <Share lang={lang} expected={descriptor} slug={id} valid={valid} approved={approvedExport} />
    </>
  );
}
