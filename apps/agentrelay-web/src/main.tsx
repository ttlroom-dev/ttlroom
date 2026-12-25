import { lazy, StrictMode, Suspense } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import './styles.css';

const PublicRoot = lazy(() => import('./public/PublicRoot'));
const isPublic =
  location.pathname === '/connect' ||
  location.pathname === '/connect/demo' ||
  location.pathname.startsWith('/a/');
const rootEl = document.getElementById('root');
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      {isPublic ? (
        <Suspense fallback={null}>
          <PublicRoot />
        </Suspense>
      ) : (
        <App />
      )}
    </StrictMode>,
  );
}
