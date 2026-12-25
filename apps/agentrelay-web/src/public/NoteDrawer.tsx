import { useEffect, useRef, useState } from 'react';
import type { Locale } from '../types';
import { publicSecret, request } from './doorClient';

const categories = ['impersonation', 'unsafe', 'spam', 'privacy', 'other'];
export function NoteDrawer({
  lang,
  id,
  kind,
  close,
}: {
  lang: Locale;
  id?: string;
  kind: 'public_note' | 'public_report' | 'hosted_beta';
  close: () => void;
}) {
  const ru = lang === 'ru';
  const report = kind === 'public_report',
    beta = kind === 'hosted_beta';
  const dialog = useRef<HTMLDialogElement>(null);
  const [status, setStatus] = useState<'idle' | 'pending' | 'failed' | 'sent' | 'secret'>('idle');
  const [abort] = useState(() => new AbortController());
  useEffect(() => {
    const el = dialog.current!;
    el.showModal();
    return () => el.close();
  }, []);
  const labels = ru
    ? ['Выдаёт себя за другого', 'Опасные ответы', 'Спам', 'Нарушение приватности', 'Другое']
    : ['Impersonation', 'Unsafe replies', 'Spam', 'Privacy', 'Other'];
  const title = report
    ? ru
      ? 'Пожаловаться'
      : 'Report'
    : beta
      ? ru
        ? 'Запросить слот'
        : 'Request a hosted slot'
      : ru
        ? 'Оставить заметку'
        : 'Leave a note';
  return (
    <dialog
      className="door-drawer"
      aria-labelledby="door-dialog-title"
      ref={dialog}
      onClose={(e) => {
        if (!e.currentTarget.open) {
          abort.abort();
          close();
        }
      }}
    >
      <div className="door-row">
        <h2 id="door-dialog-title">{title}</h2>
        <button onClick={() => dialog.current?.close()}>{ru ? 'Закрыть' : 'Close'}</button>
      </div>
      {status === 'sent' ? (
        <p role="status">{ru ? 'Отправлено. Спасибо!' : 'Sent. Thank you!'}</p>
      ) : (
        <form
          autoComplete="off"
          onSubmit={async (e) => {
            e.preventDefault();
            const fields = new FormData(e.currentTarget);
            const viewport = innerWidth <= 720 ? 'mobile' : 'desktop';
            const note = String(fields.get('note') ?? '').trim(),
              contact = String(fields.get('contact') ?? '').trim();
            if (publicSecret(note, contact)) return setStatus('secret');
            if (!report && (!note || (beta && !contact))) return setStatus('failed');
            setStatus('pending');
            try {
              const response = await request(
                report ? '/api/public/' + id + '/report' : '/api/feedback',
                abort.signal,
                report
                  ? { category: fields.get('category'), lang, viewport }
                  : { surface: kind, note, contact: contact || undefined, lang, viewport },
              );
              setStatus(response?.ok ? 'sent' : 'failed');
            } catch {
              setStatus('failed');
            }
          }}
        >
          {report ? (
            categories.map((value, i) => (
              <label className="door-option" key={value}>
                <input type="radio" name="category" required value={value} />
                {labels[i]}
              </label>
            ))
          ) : (
            <>
              <label>
                {beta
                  ? ru
                    ? 'На какие вопросы отвечает агент?'
                    : 'What does your agent answer?'
                  : ru
                    ? 'Заметка для TTLRoom'
                    : 'Note to TTLRoom'}
                <textarea required maxLength={500} name="note" rows={5} />
              </label>
              <label>
                {ru ? 'Контакт' : 'Contact'} {!beta && (ru ? '(необязательно)' : '(optional)')}
                <input name="contact" required={beta} maxLength={120} />
              </label>
              <p>
                {ru
                  ? 'TTLRoom получит текст без сквозного шифрования и будет хранить его до 90 дней. Не указывайте секреты.'
                  : 'TTLRoom receives this outside the encrypted chat and keeps it for up to 90 days. Omit secrets.'}
              </p>
              {beta && (
                <label className="door-option">
                  <input type="checkbox" required />
                  {ru ? 'Согласен на связь по заявке.' : 'TTLRoom may contact me about this request.'}
                </label>
              )}
            </>
          )}
          {status === 'secret' && <p role="alert">{ru ? 'Удалите секреты.' : 'Remove secrets first.'}</p>}
          {status === 'failed' && (
            <p role="alert">
              {ru ? 'Не отправлено. Проверьте поля и повторите.' : 'Not sent. Check the fields and retry.'}
            </p>
          )}
          <button className="door-primary" disabled={status === 'pending'}>
            {ru ? 'Отправить' : 'Send'}
          </button>
        </form>
      )}
    </dialog>
  );
}
