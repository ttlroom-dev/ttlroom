import { useEffect, useLayoutEffect, useState } from 'react';
import type { Locale } from '../types';
import { PublicDoor } from './PublicDoor';
import { AgentConnect } from './AgentConnect';
import { endpointUrl, request } from './doorClient';
import './door.css';

function preference(key: string) {
  try {
    return localStorage.getItem('ttlroom:' + key) ?? localStorage.getItem('agentrelay:' + key);
  } catch {
    return null;
  }
}
function savePreference(key: 'locale' | 'theme', value: Locale | 'light' | 'dark') {
  try {
    localStorage.setItem('ttlroom:' + key, value);
  } catch {
    // Keep the current tab usable if preference storage is disabled.
  }
}

// Resolve the showcase only in the new tab. The studio never navigates,
// even if discovery fails or the browser disables its back/forward cache.
function Demo({ lang }: { lang: Locale }) {
  const [missing, setMissing] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    request('/api/public/showcase', controller.signal)
      .then((entry) => {
        if (!controller.signal.aborted) location.replace(endpointUrl(entry.id, entry.pk));
      })
      .catch(() => {
        if (!controller.signal.aborted) setMissing(true);
      });
    return () => controller.abort();
  }, []);
  const ru = lang === 'ru';
  return (
    <section className="door-card" role="status">
      {missing
        ? ru
          ? 'Демо пока недоступно.'
          : 'Demo unavailable.'
        : ru
          ? 'Открываем демо…'
          : 'Opening demo…'}
    </section>
  );
}

export default function PublicRoot() {
  const [lang, setLang] = useState<Locale>(() =>
    (preference('locale') ?? navigator.language).startsWith('ru') ? 'ru' : 'en',
  );
  const [dark, setDark] = useState(() => preference('theme') === 'dark');
  const ru = lang === 'ru';
  const connect = location.pathname === '/connect';
  useLayoutEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    document.title = 'TTLRoom · ' + (ru ? 'Публичные боты' : 'Public bots');
  }, [lang, dark]);
  return (
    <div
      className="door"
      onFocus={(e) => {
        if (e.target.closest('header')) return;
        const rect = e.target.getBoundingClientRect();
        if (rect.bottom > innerHeight - 10 || rect.top < 80) e.target.scrollIntoView({ block: 'center' });
      }}
    >
      <header className="door-nav">
        <a href="/" className="door-brand">
          TTLRoom
        </a>
        <button
          onClick={() => {
            const next = ru ? 'en' : 'ru';
            setLang(next);
            savePreference('locale', next);
          }}
          lang={ru ? 'en' : 'ru'}
        >
          {ru ? 'EN' : 'RU'}
        </button>
        <button
          onClick={() => {
            setDark(!dark);
            savePreference('theme', dark ? 'light' : 'dark');
          }}
        >
          {dark ? (ru ? 'Светлая' : 'Light') : ru ? 'Тёмная' : 'Dark'}
        </button>
      </header>
      <main className={connect ? 'door-studio' : 'door-chat'}>
        {connect ? (
          <AgentConnect lang={lang} />
        ) : location.pathname === '/connect/demo' ? (
          <Demo lang={lang} />
        ) : (
          <PublicDoor lang={lang} />
        )}
        {!connect && (
          <a className="door-create" href="/connect">
            {ru ? 'Создать своего бота' : 'Create your own bot'}
          </a>
        )}
      </main>
    </div>
  );
}
