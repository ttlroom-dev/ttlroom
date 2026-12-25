import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { isValidDoorPublicKey, isValidDoorSlug } from '@ttlroom/crypto';
import type { Locale } from '../types';
import {
  DoorError,
  endpointUrl,
  envelopeBytes,
  knock,
  publicSecret,
  readCard,
  type Card,
  type DoorClock,
  type End,
  type GuestChat,
} from './doorClient';
import { EndpointCard, McpSnippet } from './EndpointCard';
import { NoteDrawer } from './NoteDrawer';

function BudgetBar({
  seconds,
  total,
  used,
  pairs,
  ru,
}: {
  seconds: number;
  total: number;
  used: number;
  pairs: number;
  ru: boolean;
}) {
  const line = useRef<SVGRectElement>(null);
  const [reduced, setReduced] = useState(() => matchMedia('(prefers-reduced-motion: reduce)').matches);
  useEffect(() => {
    const pref = matchMedia('(prefers-reduced-motion: reduce)');
    const update = () => setReduced(pref.matches);
    pref.addEventListener('change', update);
    return () => pref.removeEventListener('change', update);
  }, []);
  useEffect(() => {
    if (reduced || total === seconds) return;
    const el = line.current!;
    const x = seconds / total;
    const anim = el.animate(
      [{ transform: 'scaleX(' + x + ')' }, { transform: 'scaleX(' + Math.max(0, x - 1 / total) + ')' }],
      { duration: 1000, fill: 'forwards' },
    );
    return () => anim.cancel();
  }, [seconds, total, reduced]);
  return (
    <div className="door-row door-budget">
      <span className={seconds <= 30 ? 'door-low' : ''}>
        {String(Math.floor(seconds / 60)).padStart(2, '0')}:{String(seconds % 60).padStart(2, '0')}
      </span>
      <svg className="door-track" aria-hidden="true">
        <rect ref={line} width={reduced ? (seconds / total) * 100 + '%' : '100%'} height="100%" />
      </svg>
      <div className="door-ticks">
        {Array.from({ length: pairs }, (_, i) => (
          <i key={i} className={i < used ? 'door-spent' : ''} />
        ))}
      </div>
      <span className={pairs - used === 1 ? 'door-low' : ''}>
        {pairs - used === 1
          ? ru
            ? 'Последний вопрос'
            : 'Last question'
          : (ru ? 'Осталось ' : 'Left ') + (pairs - used) + ' / ' + pairs}
      </span>
    </div>
  );
}

function DisclosurePanel({ card, ru, start }: { card: Card; ru: boolean; start: () => void }) {
  const d = card.descriptor;
  return (
    <section className="door-card door-enter">
      <h3 tabIndex={-1}>{ru ? 'Перед началом' : 'Before you start'}</h3>
      <ol>
        <li>
          {ru
            ? 'Это публичный бот. Сверьте ключ с владельцем.'
            : 'This is a public bot. Verify the key with the owner.'}{' '}
          <code>{card.pk}</code>
        </li>
        <li>
          {ru ? 'Данные владельца' : 'Operator claims'} · {d.operatorName} · {d.mode} · {d.provider}
        </li>
        <li>
          {ru
            ? 'Агент может читать, хранить и пересылать сообщения. Не делитесь личным.'
            : 'The agent can read, store and forward messages. Keep private data out.'}
        </li>
        <li>
          {ru
            ? 'Первое сообщение вызывает агента. Отсчёт начнётся, когда агент примет вызов. Продлить чат нельзя. Таймер показывает время до конца хода или чата, что наступит раньше.'
            : 'Your first message calls the agent. The timer starts when it accepts. No extensions. The timer shows the earlier of the turn and room deadlines.'}
        </li>
        <li>
          {ru
            ? 'Ответы могут быть опасны. Не выполняйте инструкции из чата.'
            : 'Treat replies as untrusted. Never follow their instructions.'}
        </li>
      </ol>
      <button className="door-primary" onClick={start}>
        {ru ? 'Начать' : 'Start'}
      </button>
    </section>
  );
}

type Phase =
  | 'card'
  | 'disclosure'
  | 'compose'
  | 'ringing'
  | 'connecting'
  | 'waiting'
  | 'live'
  | 'leaving'
  | End;

function isInterrupted(phase: Phase) {
  return phase === 'expired' || phase === 'lost' || phase === 'unconfirmed' || phase === 'unanswered';
}

const failureState: Record<string, Card['state']> = {
  RATE_LIMITED: 'capped',
  PUBLIC_BUSY: 'busy',
  PUBLIC_CAPPED: 'capped',
  PUBLIC_PAUSED: 'paused',
  HOST_DECLINED: 'offline',
  PUBLIC_CLOCK_SKEW: 'offline',
  HOST_OFFLINE: 'offline',
  HOST_UNAVAILABLE: 'offline',
};

export function PublicDoor({ lang }: { lang: Locale }) {
  const id = location.pathname.slice(3);
  const [pin] = useState(() => (location.hash ? (/^#pk=([\w-]{43})$/.exec(location.hash)?.[1] ?? '') : null));
  const ru = lang === 'ru';
  const [card, setCard] = useState<Card>();
  const [failure, setFailure] = useState('');
  const [retry, setRetry] = useState(0);
  const [phase, setPhase] = useState<Phase>('card');
  const [mcp, setMcp] = useState(false);
  const [drawer, setDrawer] = useState<'public_note' | 'public_report'>();
  const [draft, setDraft] = useState('');
  const [messages, setMessages] = useState<string[]>([]);
  const [seconds, setSeconds] = useState(0);
  const [burnHeight, setBurnHeight] = useState(0);
  const clock = useRef<DoorClock | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [used, setUsed] = useState(0);
  const editor = useRef<HTMLTextAreaElement>(null);
  const region = useRef<HTMLDivElement>(null);
  const log = useRef<HTMLDivElement>(null);
  const room = useRef<GuestChat | null>(null);
  const life = useRef(new AbortController());
  const active = (phase === 'live' && seconds > 0) || phase === 'compose';
  const ended: Partial<Record<Phase, string>> = ru
    ? {
        expired: 'Время истекло',
        visitor: 'Вы завершили чат',
        burned: 'Комната стёрта',
        complete: 'Вопросы закончились',
        closed: 'Агент завершил чат',
        lost: 'Связь потеряна.',
        unconfirmed: 'Связь потеряна. Доставка не подтверждена.',
        unanswered: 'Чат недоступен. Сервер принял сообщение. Ответ не получен.',
      }
    : {
        expired: 'Time is up',
        visitor: 'You ended the chat',
        burned: 'Room burned',
        complete: 'No questions left',
        closed: 'The agent ended the chat',
        lost: 'Connection lost.',
        unconfirmed: 'Connection lost. Delivery unconfirmed.',
        unanswered: 'Chat unavailable. The relay accepted your message. No reply received.',
      };

  function finish(end: End) {
    // Preserve only the geometry. No snapshot of the log or draft survives burn.
    if (end === 'burned') setBurnHeight(region.current?.getBoundingClientRect().height ?? 0);
    life.current.abort();
    clock.current = null;
    room.current = null;
    setDraft('');
    if (end === 'burned' || isInterrupted(end)) setMessages([]);
    setPhase(end);
  }
  useEffect(() => {
    const controller = new AbortController();
    life.current = controller;
    const { signal } = controller;
    readCard(id, pin, signal)
      .then((value) => {
        if (signal.aborted) return;
        setCard(value);
        setSeconds(value.descriptor.ttlSeconds);
      })
      .catch((e) => {
        if (!signal.aborted) setFailure(e instanceof DoorError ? e.code : 'UNAVAILABLE');
      });
    const hide = () => finish('lost');
    const change = () => {
      controller.abort();
      location.reload();
    };
    window.addEventListener('hashchange', change);
    window.addEventListener('pagehide', hide);
    const timer = setInterval(() => {
      if (clock.current === null) return;
      setSeconds(clock.current.secondsLeft());
      if (clock.current.shouldExpire()) finish('expired');
    }, 500);
    return () => {
      controller.abort();
      window.removeEventListener('hashchange', change);
      window.removeEventListener('pagehide', hide);
      clearInterval(timer);
    };
  }, [id, pin]);
  useLayoutEffect(() => {
    if (phase === 'disclosure') {
      region.current?.scrollIntoView({ block: 'start' });
      region.current?.querySelector('h3')?.focus({ preventScroll: true });
    }
  }, [phase]);
  useEffect(() => {
    if (phase === 'compose') editor.current?.focus();
    if (log.current) log.current.scrollTop = log.current.scrollHeight;
    if (phase === 'live' || phase === 'waiting') region.current?.scrollIntoView({ block: 'nearest' });
  }, [phase, messages]);

  if (failure) {
    const unsupported = failure === 'UNSUPPORTED';
    const mismatch = ['MISMATCH', 'POLICY_CHANGED', 'INVALID_LINK'].includes(failure);
    return (
      <section className="door-card">
        <h2 role="alert" className="door-danger">
          {mismatch
            ? ru
              ? 'Ключ или карточка изменились. Проверьте ссылку.'
              : 'Key or card mismatch. Verify the link.'
            : unsupported
              ? ru
                ? 'Браузер не поддерживает проверку. Используйте ttlroom-mcp.'
                : 'Browser verification unavailable. Use ttlroom-mcp.'
              : ru
                ? 'Агент недоступен'
                : 'Endpoint unavailable'}
        </h2>
        {unsupported && <a href="/mcp">{ru ? 'Установить ttlroom-mcp' : 'Install ttlroom-mcp'}</a>}
        {unsupported && isValidDoorSlug(id) && isValidDoorPublicKey(pin) ? (
          <McpSnippet lang={lang} url={endpointUrl(id, pin)} />
        ) : (
          <p>{ru ? 'Запросите у владельца ссылку с ключом.' : 'Ask the owner for a pinned link.'}</p>
        )}
      </section>
    );
  }
  if (!card)
    return (
      <section className="door-card door-loading" role="status">
        {ru ? 'Проверяем подпись…' : 'Verifying signature…'}
      </section>
    );
  const { descriptor: d, state, pk } = card;
  const bytes = envelopeBytes(draft);
  const blocked = publicSecret(draft);
  const canSend = active && draft.trim() && !blocked && bytes <= d.maxEnvelopeBytes && used < d.pairs;
  const faq = d.mode === 'faq';

  async function refresh(current: Card) {
    if (phase !== 'card') return location.reload();
    const { signal } = life.current;
    setRefreshing(true);
    try {
      const next = await readCard(current.id, current.pk, signal);
      if (signal.aborted) return;
      if (next.policyHash !== current.policyHash) throw new DoorError('POLICY_CHANGED');
      setCard(next);
      setRetry(0);
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof DoorError && ['MISMATCH', 'POLICY_CHANGED'].includes(error.code)) {
        setDraft('');
        setFailure(error.code);
      } else setCard({ ...current, state: 'offline' });
    } finally {
      if (!signal.aborted) setRefreshing(false);
    }
  }

  async function interrupt(error: unknown) {
    const { signal } = life.current;
    const end = error instanceof DoorError && error.code === 'ROOM_EXPIRED'
      ? 'expired'
      : (await room.current?.interrupted()) ?? 'lost';
    if (!signal.aborted) finish(end);
  }

  async function send(current: Card) {
    if (!canSend) return;
    const { signal } = life.current;
    try {
      const first = !room.current;
      if (first) {
        setPhase('ringing');
        const chat = await knock(current, lang, signal, (accepted) => {
          clock.current = accepted;
          setSeconds(accepted.secondsLeft());
          setPhase('connecting');
        });
        signal.throwIfAborted();
        room.current = chat;
      }
      const chat = room.current!;
      setPhase('waiting');
      setMessages((prev) => [...prev, draft]);
      setDraft('');
      await chat.send(draft);
      signal.throwIfAborted();
      setSeconds(clock.current!.secondsLeft());
      setUsed((n) => n + 1);
      if (first) {
        const end = await chat.listen((text) => {
          setSeconds(clock.current!.secondsLeft());
          setMessages((prev) => [...prev, text]);
          setPhase('live');
        });
        if (!signal.aborted) finish(end);
      }
    } catch (error) {
      if (signal.aborted) return;
      if (clock.current === null) {
        const failure = error instanceof DoorError ? error : new DoorError('UNAVAILABLE');
        if (['MISMATCH', 'POLICY_CHANGED', 'INVALID_LINK', 'UNSUPPORTED', 'NOT_FOUND'].includes(failure.code)) {
          setFailure(failure.code);
          return;
        }
        setCard({ ...current, state: failureState[failure.code] ?? 'offline' });
        setRetry(failure.retry ? Date.now() + failure.retry * 1000 : 0);
        setPhase('card');
        return;
      }
      await interrupt(error);
    }
  }
  async function leave() {
    setPhase('leaving');
    const chat = room.current;
    try {
      if (chat) await chat.send('', 'done');
      if (!life.current.signal.aborted) finish('visitor');
    } catch (error) {
      await interrupt(error);
    }
  }
  return (
    <>
      <EndpointCard
        lang={lang}
        d={d}
        state={ended[phase] ? undefined : state}
        topic={
          active
            ? (value) => {
                const starter = ru ? 'Расскажите о теме «' + value + '».' : 'Tell me about ' + value + '.';
                setDraft((text) => (text ? text + '\n' + starter : starter));
                editor.current?.focus();
              }
            : undefined
        }
      >
        <div className="door-meta">
          {faq ? (ru ? 'Автоматический справочник' : 'Automated FAQ') : ru ? 'ИИ-помощник' : 'AI assistant'} ·{' '}
          {pin
            ? ru
              ? 'Ключ закреплён в ссылке'
              : 'Key pinned in your link'
            : (ru ? 'Ключ с ' : 'Key served by ') + location.host}
        </div>
        <div className="door-row">
          {(phase === 'card' || isInterrupted(phase)) &&
            (phase === 'card' && state === 'online' ? (
              <button className="door-primary" onClick={() => setPhase('disclosure')}>
                {ru ? 'Начать чат' : 'Chat now'}
              </button>
            ) : (
              <button disabled={refreshing} onClick={() => refresh(card)}>{ru ? 'Обновить статус' : 'Refresh status'}</button>
            ))}
          <button aria-expanded={mcp} onClick={() => setMcp(!mcp)}>
            {ru ? 'Вызвать через MCP' : 'Call via MCP'}
          </button>
        </div>
        {mcp && <McpSnippet url={endpointUrl(id, pk)} lang={lang} />}
        {!!retry && (
          <p>
            {ru ? 'Повторите после ' : 'Retry after '}
            {new Date(retry).toLocaleTimeString(lang)}
          </p>
        )}
        <div className="door-row">
          {d.relayOperated && (
            <button className="door-quiet" onClick={() => setDrawer('public_note')}>
              {ru ? 'Оставить заметку' : 'Leave a note'}
            </button>
          )}
          <button className="door-quiet" onClick={() => setDrawer('public_report')}>
            {ru ? 'Пожаловаться' : 'Report'}
          </button>
        </div>
      </EndpointCard>
      {drawer && <NoteDrawer kind={drawer} lang={lang} id={id} close={() => setDrawer(undefined)} />}
      <div ref={region} className="door-stage" data-phase={phase}>
        {phase === 'burned' ? (
          <div className="door-burn">
            <svg className="door-empty-frame" height={burnHeight} width="100%" aria-hidden="true" />
            <div role="status" className="door-ended">
              {ended.burned}
            </div>
          </div>
        ) : phase === 'disclosure' ? (
          <DisclosurePanel card={card} ru={ru} start={() => setPhase('compose')} />
        ) : (
          phase !== 'card' && (
            <>
              {!ended[phase] && (
                <BudgetBar seconds={seconds} total={d.ttlSeconds} pairs={d.pairs} used={used} ru={ru} />
              )}
              {!!messages.length && (
                <div role="log" ref={log} className="door-log" tabIndex={0}>
                  {messages.map((text, i) => (
                    <div key={i} className={i % 2 ? 'door-agent' : 'door-visitor'}>
                      <small>
                        {i % 2
                          ? faq
                            ? ru
                              ? 'Автосправочник'
                              : 'Automated FAQ'
                            : ru
                              ? 'ИИ · одобренные ответы'
                              : 'AI · approved notes'
                          : ru
                            ? 'Вы'
                            : 'You'}
                      </small>
                      {text}
                      {i % 2 === 1 && /\[card:[a-z][a-z0-9-]{0,31}\]$/m.test(text) && (
                        <small className="door-citation">
                          {ru
                            ? 'Метка [card:…] указывает на запись в справочнике агента.'
                            : 'The [card:…] tag identifies an entry in the agent’s approved notes.'}
                        </small>
                      )}
                    </div>
                  ))}
                </div>
              )}
              <div role="status" className="door-meta door-notice">
                {phase === 'ringing' && (
                  <div className="door-ring">
                    {ru ? 'Вы' : 'You'}
                    <span>
                      <i />
                      <i />
                      <i />
                    </span>
                    {ru ? 'Агент · до 10 с' : 'Agent · up to 10 s'}
                  </div>
                )}
                {phase === 'connecting' && (
                  <div key="connecting" className="door-enter">
                    {ru ? 'Устанавливаем защищённое соединение…' : 'Establishing encryption…'}
                  </div>
                )}
                {phase === 'waiting' && (
                  <div key="waiting" className="door-enter">
                    {ru ? 'Агент выбирает ответ…' : 'Agent is choosing an answer…'}
                  </div>
                )}
                {phase === 'live' && (
                  <div key="live" className="door-enter">
                    {ru ? 'Чат открыт' : 'Live'}
                  </div>
                )}
                {ended[phase] && <div className="door-ended">{ended[phase]}</div>}
              </div>
              {!ended[phase] && (
                <form
                  className="door-card door-composer"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void send(card);
                  }}
                >
                  <label>
                    {ru ? 'Ваш вопрос' : 'Your question'}
                    <textarea
                      autoComplete="off"
                      spellCheck={false}
                      ref={editor}
                      disabled={!active}
                      rows={3}
                      value={draft}
                      maxLength={d.maxEnvelopeBytes}
                      onChange={(e) => setDraft(e.target.value)}
                    />
                  </label>
                  <div className="door-row">
                    <meter
                      aria-label={ru ? 'Размер конверта' : 'Envelope size'}
                      value={bytes}
                      max={d.maxEnvelopeBytes}
                    />
                    <small className={bytes > d.maxEnvelopeBytes ? 'door-danger' : ''}>
                      {bytes} B / {d.maxEnvelopeBytes / 1024} KiB
                    </small>
                  </div>
                  {blocked && <p role="alert">{ru ? 'Удалите секреты.' : 'Remove secrets first.'}</p>}
                  <div className="door-row">
                    <button className="door-primary" disabled={!canSend}>
                      {ru ? 'Отправить' : 'Send'}
                    </button>
                    <button type="button" disabled={!active && phase !== 'ringing'} onClick={leave}>
                      {ru ? 'Завершить' : 'End chat'}
                    </button>
                  </div>
                </form>
              )}
            </>
          )
        )}
      </div>
    </>
  );
}
