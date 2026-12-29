import { useState } from 'react';
import type { Locale } from '../types';
import { CopyBlock, McpSnippet } from './EndpointCard';

function Social({ url, channel, lang }: { url: string; channel: string; lang: Locale }) {
  const [intro, setIntro] = useState(lang === 'ru' ? 'Задайте вопрос моему боту' : 'Ask my bot a question');
  return (
    <>
      <label>
        {channel}
        <textarea value={intro} onChange={(e) => setIntro(e.target.value)} />
      </label>
      <CopyBlock lang={lang} text={intro + '\n' + url} />
    </>
  );
}

export function ShareKit({ url, lang }: { url: string; lang: Locale }) {
  const label = lang === 'ru' ? 'Задать вопрос' : 'Ask a question';
  return (
    <>
      <CopyBlock text={url} lang={lang} />
      <Social url={url} channel="X" lang={lang} />
      <Social url={url} channel="Telegram" lang={lang} />
      <h3>Markdown</h3>
      <CopyBlock lang={lang} text={'[' + label + '](' + url + ')'} />
      <h3>HTML</h3>
      <CopyBlock lang={lang} text={'<a rel="noreferrer" href="' + url + '">' + label + '</a>'} />
      <McpSnippet lang={lang} url={url} />
    </>
  );
}
