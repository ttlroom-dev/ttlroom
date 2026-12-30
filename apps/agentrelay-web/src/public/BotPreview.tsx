import { disclosure } from './presets';
import { useState } from 'react';
import type { DoorDescriptor } from '@ttlroom/crypto';
import type { Locale } from '../types';
import { EndpointCard } from './EndpointCard';
import { envelopeBytes, faqReply, type Fact } from './doorClient';

export function BotPreview({
  lang,
  descriptor,
  facts,
  cards,
  usable,
}: {
  lang: Locale;
  descriptor: DoorDescriptor;
  facts: Fact[];
  cards: boolean;
  usable: boolean;
}) {
  const ru = lang === 'ru';
  const [question, setQuestion] = useState('');
  const [testRu, setTestRu] = useState(ru);
  const [sent, setSent] = useState('');
  const bytes = envelopeBytes(question);
  const tooLong = bytes > descriptor.maxEnvelopeBytes;
  const reply = sent && usable && !tooLong ? faqReply(facts, sent, testRu && !!descriptor.ru) : '';
  function edit(text: string) {
    setQuestion(text);
    setSent('');
  }
  return (
    <aside>
      <h2>{ru ? '2. Проверить' : '2. Check'}</h2>
      <EndpointCard
        d={descriptor}
        lang={lang}
        preview
        topic={(value) => {
          setTestRu(ru);
          edit(ru ? 'Расскажите о теме «' + value + '».' : 'Tell me about ' + value + '.');
        }}
      />
      <p>{disclosure(descriptor, ru)}</p>
      {!cards ? <>
      <p>{ru
        ? 'Ответы появятся после запуска на вашем хосте. Предпросмотр не вызывает модель или скрипт.'
        : 'Live replies come from your configured provider or script on your host. Preview makes no calls.'}</p>
      {question && <output aria-live="polite">{ru ? 'Гость отправит: ' : 'Visitor sends: '}{question}</output>}
      </> :
      <section className="door-card">
        <h3>{ru ? 'Проверка без сети и расхода лимита' : 'Offline tester · no quota used'}</h3>
        {descriptor.mode === 'api' && <p>{ru
          ? 'Совпадение отправляется как есть. Если совпадения нет, ИИ выбирает из этих карточек.'
          : 'A match here is sent as is. On a miss, the AI picks from these cards.'}</p>}
        <div className="door-row">
          {['EN', 'RU'].map((code) => (
            <button
              key={code}
              aria-pressed={testRu === (code === 'RU')}
              onClick={() => setTestRu(code === 'RU')}
            >
              {ru ? 'Ответ' : 'Reply'} · {code}
            </button>
          ))}
        </div>
        <label>
          {ru ? 'Ваш вопрос' : 'Your question'}
          <textarea value={question} onChange={(e) => edit(e.target.value)} />
        </label>
        <span>
          {bytes} / {descriptor.maxEnvelopeBytes} B
        </span>
        <button disabled={!usable || tooLong || !question.trim()} onClick={() => setSent(question)}>
          {ru ? 'Проверить ответ' : 'Test reply'}
        </button>
        <output aria-live="polite">
          {testRu ? (descriptor.ru ? 'RU' : 'RU → EN') : 'EN'} ·{' '}
          {tooLong
            ? ru
              ? 'Вопрос слишком длинный'
              : 'Question too long'
            : !usable
              ? ru
                ? 'Проверьте карточки'
                : 'Check cards'
              : reply && reply + ' · ' + envelopeBytes(reply) + ' B'}
        </output>
      </section>}
    </aside>
  );
}
