import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import {
  CATEGORIES, isDemoMode, isLogsEnabled, getLogs, subscribeLogs, clearLogs, formatEntry, logsToText, logsToJSONL,
} from './logger';

const LEVEL_ORDER = { debug: 0, info: 1, warn: 2, error: 3 };

function download(filename, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const clock = iso => {
  const d = new Date(iso);
  const p = (n, s = 2) => String(n).padStart(s, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
};

function inlineData(data) {
  if (data === undefined || data === null || typeof data !== 'object') return '';
  return Object.entries(data)
    .map(([key, value]) => `${key}=${typeof value === 'object' ? JSON.stringify(value) : value}`)
    .join('  ');
}

// Painel de logs (só leitura). Mostra o que o navegador fez: geração e troca de
// chaves, cofre, autenticação, mensagens e grupos. Nunca mostra segredos.
export default function LogPanel() {
  const entries = useSyncExternalStore(subscribeLogs, getLogs, getLogs);
  const [open, setOpen] = useState(false);
  const [hidden, setHidden] = useState(() => new Set());
  const [minLevel, setMinLevel] = useState('debug');
  const [query, setQuery] = useState('');
  const [follow, setFollow] = useState(true);
  const [copied, setCopied] = useState(false);
  const listRef = useRef(null);

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return entries.filter(entry => {
      if (hidden.has(entry.category)) return false;
      if (LEVEL_ORDER[entry.level] < LEVEL_ORDER[minLevel]) return false;
      if (!needle) return true;
      return formatEntry(entry).toLowerCase().includes(needle);
    });
  }, [entries, hidden, minLevel, query]);

  // Com o painel aberto, a página ganha uma folga embaixo para que o conteúdo
  // continue alcançável por rolagem (o painel não fica por cima dele).
  useEffect(() => {
    if (!open) return undefined;
    document.body.classList.add('has-log-panel');
    return () => document.body.classList.remove('has-log-panel');
  }, [open]);

  useEffect(() => {
    if (open && follow && listRef.current) listRef.current.scrollTop = listRef.current.scrollHeight;
  }, [visible, open, follow]);

  function toggleCategory(category) {
    setHidden(previous => {
      const next = new Set(previous);
      if (next.has(category)) next.delete(category); else next.add(category);
      return next;
    });
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(logsToText(visible));
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      download('chat-logs.txt', logsToText(visible), 'text/plain');
    }
  }

  const stamp = () => new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);

  if (!isLogsEnabled()) return null; // logs desligados: nem o botão aparece

  if (!open) {
    return (
      <button type="button" className="log-toggle" onClick={() => setOpen(true)} aria-label="Abrir logs">
        Logs <span className="count">{entries.length}</span>
      </button>
    );
  }

  return (
    <section className="log-panel" aria-label="Logs do aplicativo">
      <div className="log-head">
        <strong>Logs</strong>
        <span className="muted small">
          {visible.length} de {entries.length} · só nesta aba, nada é enviado nem gravado
          {isDemoMode() ? ' · chaves privadas VISÍVEIS (modo demonstração)' : ' · segredos nunca aparecem'}
        </span>
        <div className="log-actions">
          <button type="button" className="secondary" onClick={copy}>{copied ? 'Copiado' : 'Copiar'}</button>
          <button type="button" className="secondary" onClick={() => download(`chat-logs-${stamp()}.txt`, logsToText(visible), 'text/plain')}>Baixar .txt</button>
          <button type="button" className="secondary" onClick={() => download(`chat-logs-${stamp()}.jsonl`, logsToJSONL(visible), 'application/x-ndjson')}>Baixar .jsonl</button>
          <button type="button" className="secondary" onClick={clearLogs}>Limpar</button>
          <button type="button" className="secondary" onClick={() => setOpen(false)}>Fechar</button>
        </div>
      </div>

      {isDemoMode() && (
        <p className="log-demo-banner" role="alert">
          Modo demonstração: as chaves PRIVADAS aparecem nestes logs (e no console do navegador e nos arquivos
          baixados). Use só com contas de teste e não compartilhe este conteúdo.
        </p>
      )}

      <div className="log-filters">
        {Object.entries(CATEGORIES).map(([category, label]) => (
          <button
            key={category} type="button"
            className={`log-chip cat-${category}${hidden.has(category) ? ' off' : ''}`}
            aria-pressed={!hidden.has(category)} onClick={() => toggleCategory(category)}
          >{label}</button>
        ))}
        <select value={minLevel} onChange={e => setMinLevel(e.target.value)} aria-label="Nível mínimo">
          <option value="debug">Tudo</option>
          <option value="info">Info e acima</option>
          <option value="warn">Avisos e erros</option>
          <option value="error">Só erros</option>
        </select>
        <input
          type="search" value={query} onChange={e => setQuery(e.target.value)}
          placeholder="Buscar (usuário, evento, fingerprint…)" aria-label="Buscar nos logs"
        />
        <label className="check-row log-follow">
          <input type="checkbox" checked={follow} onChange={e => setFollow(e.target.checked)} />
          <span>Seguir novos</span>
        </label>
      </div>

      <div className="log-list" ref={listRef}>
        {visible.length === 0 ? (
          <p className="muted small">Nenhum evento para mostrar com estes filtros.</p>
        ) : visible.map(entry => (
          <details key={entry.id} className={`log-row level-${entry.level}`}>
            <summary>
              <span className="log-time">{clock(entry.time)}</span>
              <span className={`log-cat cat-${entry.category}`}>{CATEGORIES[entry.category] || entry.category}</span>
              <span className="log-event">{entry.event}</span>
              <span className="log-msg">{entry.message}</span>
              {entry.data !== undefined && <span className="log-data">{inlineData(entry.data)}</span>}
            </summary>
            {entry.data !== undefined && <pre className="log-json">{JSON.stringify(entry.data, null, 2)}</pre>}
          </details>
        ))}
      </div>
    </section>
  );
}
