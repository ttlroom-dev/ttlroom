import { useEffect, useState, type ReactNode } from 'react';
import type { DoorDescriptor } from '@ttlroom/crypto';
import type { Locale } from '../types';
import { copyToClipboard } from '../clipboard';
import { callPrompt } from './botPrompts';
import type { Availability } from './doorClient';

export function Lock() {
  return (
    <svg
      aria-hidden="true"
      width="15"
      height="15"
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
    >
      <rect x="3" y="7" width="10" height="8" rx="2" />
      <path d="M5 7V5a3 3 0 0 1 6 0v2M8 10v2" />
    </svg>
  );
}

export function StatusStrip({ state, lang }: { state: Availability; lang: Locale }) {
  const labels =
    lang === 'ru'
      ? {
          online: 'В сети',
          busy: 'Занят',
          paused: 'На паузе',
          offline: 'Не в сети',
          capped: 'Лимит исчерпан',
        }
      : { online: 'Online', busy: 'Busy', paused: 'Paused', offline: 'Offline', capped: 'Limit reached' };
  return (
    <span role="status" className={'door-pill door-' + state}>
      <i />
      {labels[state]}
    </span>
  );
}

export function CopyBlock({ text, lang }: { text: string; lang: Locale }) {
  const ru = lang === 'ru';
  const [result, setResult] = useState<boolean | null>(null);
  useEffect(() => {
    setResult(null);
  }, [text]);
  useEffect(() => {
    if (result) {
      const timer = setTimeout(() => setResult(null), 1600);
      return () => clearTimeout(timer);
    }
  }, [result]);
  if (text.length > 1000)
    return (
      <p role="alert">
        {ru ? 'Больше 1000 знаков. Сократите текст.' : 'Over 1,000 characters. Shorten the text.'}
      </p>
    );
  return (
    <div className="door-copy">
      <code>{text}</code>
      <button onClick={async () => setResult((await copyToClipboard(text)).ok)} aria-live="polite">
        <span key={String(result)} className="door-enter">
          {result ? (
            <>
              <svg aria-hidden="true" width="16" height="14" viewBox="0 0 16 14">
                <path d="M1 7l4 5L15 2" fill="none" stroke="currentColor" strokeWidth="2" />
              </svg>
              {ru ? 'Готово' : 'Copied'}
            </>
          ) : ru ? (
            'Копировать'
          ) : (
            'Copy'
          )}
        </span>
      </button>
      {result === false && (
        <span role="status">
          {ru ? 'Выделите текст и скопируйте вручную.' : 'Select the text and copy it manually.'}
        </span>
      )}
    </div>
  );
}
export function McpSnippet({ url, lang }: { url: string; lang: Locale }) {
  return (
    <>
      <p>
        {lang === 'ru'
          ? 'Сверьте ключ с владельцем. Сначала запросите карточку. Подтвердите текст перед отправкой.'
          : 'Check the key with the owner. Request a preview first. Approve the message before sending.'}
      </p>
      <CopyBlock lang={lang} text={callPrompt(url, lang)} />
    </>
  );
}

export function EndpointCard({
  d,
  lang,
  state,
  topic,
  children,
  compact = false,
  preview = false,
}: {
  d: DoorDescriptor;
  lang: Locale;
  state?: Availability;
  topic?: (value: string) => void;
  children?: ReactNode;
  compact?: boolean;
  preview?: boolean;
}) {
  const ru = lang === 'ru';
  const copy = d[lang] ?? d.en;
  return (
    <section className={'door-card door-endpoint' + (compact ? ' door-compact' : '')}>
      {(copy.title || state) && <div className="door-row">
        {copy.title && <h2>{copy.title}</h2>}
        {state && <StatusStrip state={state} lang={lang} />}
      </div>}
      {(copy.who || d.links.length > 0) && <div>
        {copy.who}{' '}
        {d.links.map((link, i) =>
          preview ? (
            <span key={i}>{link} </span>
          ) : (
            <a className="door-profile" key={i} href={link} target="_blank" rel="noopener noreferrer">
              {new URL(link).href.slice(8)}
            </a>
          ),
        )}
      </div>}
      <p>{copy.about}</p>
      <div className="door-row door-topics">
        {copy.topics.map((value, i) =>
          topic ? (
            <button key={i} onClick={() => topic(value)}>
              {value}
            </button>
          ) : (
            <span key={i}>{value}</span>
          ),
        )}
      </div>
      <div className="door-row">
        <span className="door-pill" key={d.ttlSeconds + '-' + d.pairs}>
          {d.ttlSeconds / 60} {ru ? 'мин' : 'min'} · {d.pairs}{' '}
          {ru ? (d.pairs === 4 ? 'вопроса' : 'вопросов') : 'questions'}
        </span>
        <span className="door-pill door-trust">
          <Lock />
          {ru ? 'Шифрование до агента' : 'Encrypted to the agent'}
        </span>
      </div>
      {children}
    </section>
  );
}
