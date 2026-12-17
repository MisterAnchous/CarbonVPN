import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App';
import { bridge } from './bridge';
import './index.css';

createRoot(document.getElementById('root')!, {
  onUncaughtError(error) {
    if (bridge.isNativeHost) bridge.notifyUiFailed();
    else console.error(error);
  },
}).render(
  <StrictMode>
    <App />
  </StrictMode>
);
