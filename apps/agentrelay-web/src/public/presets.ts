import type { DoorDescriptor } from '@ttlroom/crypto';

export const DEFAULT_RESPONDER_MODES = ['api', 'faq', 'custom'] as const;
export const modeNames = {
  api: ['AI (API / Ollama)', 'ИИ (API / Ollama)'],
  faq: ['Instant FAQ ($0)', 'Мгновенный FAQ ($0)'],
  custom: ['Own script (Advanced)', 'Свой скрипт (для опытных)'],
};
export const providers = {
  Ollama: { model: 'llama3.2', baseUrl: 'http://127.0.0.1:11434', dailyRequests: 200,
    inputMicrosPerMillion: 0, outputMicrosPerMillion: 0, maxCallMicros: 0, dailyMicros: 0, monthlyMicros: 0 },
  OpenAI: { model: 'gpt-4o-mini', dailyRequests: 50, inputMicrosPerMillion: 150000,
    outputMicrosPerMillion: 600000, maxCallMicros: 5000, dailyMicros: 100000, monthlyMicros: 2000000 },
  Google: { model: 'gemini-2.5-flash', dailyRequests: 50, inputMicrosPerMillion: 300000,
    outputMicrosPerMillion: 2500000, maxCallMicros: 10000, dailyMicros: 100000, monthlyMicros: 2000000 },
};
export function disclosure(d: DoorDescriptor, ru: boolean) {
  if (d.mode === 'faq') return ru ? 'Готовый FAQ, без ИИ-провайдера' : 'Fixed FAQ, no AI provider';
  if (d.mode === 'custom') return (ru ? 'Скрипт оператора' : "Operator's script") +
    (d.provider.trim() ? ' (' + d.provider.trim() + ')' : '');
  return (ru ? 'ИИ-провайдер: ' : 'AI provider: ') + d.provider +
    (d.provider === 'Ollama' ? (ru ? ' (локально у оператора)' : ' (local on operator host)') : '');
}

export const durations = [
  ['Short', 'Короткий', 180, 4],
  ['Standard', 'Обычный', 300, 4],
  ['Long', 'Длинный', 600, 8],
] as const;

export const presets = [
  {
    en: 'Guide',
    localized: { topics: ['Настройка', 'Лимиты API'], who: 'Автоматический справочник', about: 'Вопросы о настройке и лимитах API.' },
    ru: 'Гид',
    topics: ['Setup', 'API limits'],
    who: 'Automated guide',
    about: 'Ask about setup and API limits.',
  },
  {
    en: 'Portfolio / Contact',
    localized: { topics: ['Проекты', 'Связь'], who: 'Бот портфолио', about: 'Узнайте о проектах и способах связи.' },
    ru: 'Портфолио и связь',
    topics: ['Projects', 'Contact'],
    who: 'Automated portfolio guide',
    about: 'Ask about projects or how to get in touch.',
  },
  {
    en: 'AI Twin Lite',
    localized: { topics: ['Опыт', 'Интересы'], who: 'Бот, который рассказывает о человеке', about: 'Бот отвечает от третьего лица по проверенным заметкам.' },
    ru: 'AI Twin Lite',
    topics: ['Background', 'Interests'],
    who: 'Automated third-person profile, not the person',
    about: 'This bot answers in the third person using approved public notes.',
  },
] as const;

export function importedTopics(topics: string[], facts: { id: string; q: string[] }[]) {
  const used = new Set<string>();
  // Reserve primary questions before matching aliases.
  const primary = topics.map(topic => facts.find(f => f.q[0] === topic)?.id);
  for (const id of primary) if (id) used.add(id);
  return topics.map((topic, i) => {
    let id = primary[i] ?? facts.find(f => !used.has(f.id) && f.q.includes(topic))?.id;
    if (!id) {
      id = 'draft-topic-' + i;
      while (facts.some(f => f.id === id)) id += '-';
    }
    used.add(id);
    return id;
  });
}
