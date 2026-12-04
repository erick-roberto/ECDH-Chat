import { io } from 'socket.io-client';
import { log } from './logger';

const URL = import.meta.env.VITE_SOCKET_URL || 'http://localhost:3000';

export function createSocket() {
  return io(URL, { autoConnect: false, transports: ['websocket', 'polling'] });
}

// Resumo da resposta do servidor: só campos pequenos, nunca conteúdo.
function summarize(response) {
  const out = { success: response?.success === true };
  for (const key of ['code', 'message', 'delivered', 'queued', 'deleted', 'created']) {
    if (response?.[key] !== undefined) out[key] = response[key];
  }
  for (const key of ['messages', 'groupKeys']) {
    if (Array.isArray(response?.[key])) out[`${key}_count`] = response[key].length;
  }
  return out;
}

export function emitAck(socket, event, payload) {
  return new Promise((resolve, reject) => {
    if (!socket?.connected) {
      log.error('net', event, 'Não conectado ao servidor', {});
      return reject(new Error('Não conectado ao servidor.'));
    }
    const started = performance.now();
    log.debug('net', event, '→ enviado ao servidor', { payload });
    const timeout = setTimeout(() => {
      log.error('net', event, 'Tempo esgotado esperando o servidor', { ms: Math.round(performance.now() - started) });
      reject(new Error(`Tempo esgotado no evento ${event}.`));
    }, 8000);
    socket.emit(event, payload, response => {
      clearTimeout(timeout);
      if (!response) {
        log.error('net', event, 'Resposta vazia do servidor', {});
        return reject(new Error('Resposta vazia do servidor.'));
      }
      const summary = summarize(response);
      log[summary.success ? 'debug' : 'warn']('net', event, summary.success ? '← servidor respondeu ok' : '← servidor recusou', {
        ms: Math.round(performance.now() - started), ...summary,
      });
      resolve(response);
    });
  });
}
