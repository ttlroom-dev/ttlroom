import type { Locale } from '../types';

export function EndpointTeaser({ locale }: { locale: Locale }) {
  return (
    <div className="endpoint-teaser">
      <a href="/mcp#contacts">{locale === 'ru' ? 'Контакты' : 'Contacts'}</a> ·{' '}
      <a href="/connect" target="_blank" rel="noopener noreferrer">
        {locale === 'ru' ? 'Публичные боты' : 'Public bots'}
      </a>
    </div>
  );
}

export function RoomFeedback({
  locale,
  wiped,
  onOpen,
}: {
  locale: Locale;
  wiped?: boolean;
  onOpen: (button: HTMLButtonElement) => void;
}) {
  return (
    <div className="room-feedback">
      {!wiped && <EndpointTeaser locale={locale} />}
      <button
        type="button"
        aria-haspopup="dialog"
        onClick={(e) => onOpen(e.currentTarget)}
        data-testid="room-feedback"
      >
        {locale === 'ru' ? 'Оставить отзыв' : 'Leave feedback'}
      </button>
    </div>
  );
}
