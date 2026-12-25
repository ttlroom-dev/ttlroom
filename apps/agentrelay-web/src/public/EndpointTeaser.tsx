import type { Locale } from '../types';

export function EndpointTeaser({ locale }: { locale: Locale }) {
  return (
    <div className="endpoint-teaser">
      {locale === 'ru'
        ? 'Пусть с вашим агентом говорят — в рамках бюджета.'
        : 'Let people talk to your agent — on a budget.'}{' '}
      <a href="/connect" target="_blank" rel="noopener noreferrer">
        {locale === 'ru' ? 'Подключить своего →' : 'Connect yours →'}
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
